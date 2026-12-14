// Basalt: XHTTP по HTTP/3 через ворота на UDP 443 ноды, запасной путь — тот же вход XHTTP по TCP внутри Reality.
// Запуск: node --test --test-timeout=30000 --test-force-exit test/basalt.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openDb } from '../server/db.mjs';
import { createExits } from '../server/exits.mjs';
import { GT_SOCK, createNodes, XH_SOCK, XMUX, XMUX_BASALT, XMUX_BASALT_NODE, PAD_BASALT, PAD_ACCEPT } from '../server/nodes.mjs';

const TPL = { version: '1', tpl: '{"remarks":"${REMARK}","outbounds":[$PROXY_OUTBOUND]}', outbounds: {
  vision: '{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"$DOMAIN","port":443,"users":[{"id":"$xray_uuid_vrv","flow":"xtls-rprx-vision","encryption":"none"}]}]},"streamSettings":{"network":"raw","security":"tls","tlsSettings":{"serverName":"$DOMAIN","fingerprint":"$fpBro"}}}',
  xhttp: '{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"$DOMAIN","port":443,"users":[{"id":"$xray_uuid_vrv","encryption":"none"}]}]},"streamSettings":{"network":"xhttp","security":"tls","tlsSettings":{"serverName":"$DOMAIN","alpn":["h2"],"fingerprint":"$fpBro"},"xhttpSettings":{"path":"/$path_xhttp","mode":"stream-up"}}}',
  hy2: '{"tag":"proxy","protocol":"hysteria","settings":{"address":"$DOMAIN","port":443,"version":2},"streamSettings":{"network":"hysteria","security":"tls","tlsSettings":{"serverName":"$DOMAIN","alpn":["h3"]},"hysteriaSettings":{"version":2,"auth":"$xray_shortIds_vrv"}}}' } };

function setup({ gate = true, udp = 'basalt', running = true } = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'mp-bs-'));
  if (gate) writeFileSync(join(dir, 'monolit-gate-linux-amd64'), 'сборка ворот');
  process.env.MP_GATE_DIR = dir;
  const db = openDb(join(dir, 'm.db'));
  db.prepare("INSERT INTO users (name, token, uuid, hy2, created_at) VALUES ('a', 'tok0000000000000', '11111111-1111-4111-8111-111111111111', 'h', 1)").run();
  const xray = { detect: () => ({ vision: { tag: 'v', port: 443, listen: '0.0.0.0', reality: true } }), addClient: async () => {}, removeClient: async () => {} };
  const exits = createExits({ db, log: () => {} });
  const users = () => db.prepare('SELECT * FROM users ORDER BY id').all();
  const srv = { name: 'main', domain: 'vpn.example.ru', fp: 'firefox', xhttpPath: '', ports: { vision: 443 }, reality: { pub: 'P', sid: 's' } };
  const mk = () => createNodes({ db, xray, log: () => {}, dayOf: () => '2026-12-01', users, exits, server: () => srv, awg: { ready: () => false } });
  mk();
  db.prepare("INSERT INTO nodes (name, addr, key_hash, priv, pub, sid, link_uuid, created_at, domain, udp, info) VALUES ('msk', '203.0.113.50', 'k', 'p', 'NPUB', 'nsid', '22222222-2222-4222-8222-222222222222', 1, 'ru.example.ru', ?, ?)")
    .run(udp, JSON.stringify({ cert: 'ru.example.ru', mirror: true, gate: running }));
  const nodes = mk();
  const kit = db.prepare('SELECT id FROM kits LIMIT 1').get().id;
  const line = (name, proto) => Number(db.prepare('INSERT INTO kit_lines (kit_id, pos, name, out, via, proto) VALUES (?, 9, ?, 0, 1, ?)').run(kit, name, proto).lastInsertRowid);
  const node = () => db.prepare('SELECT * FROM nodes WHERE id = 1').get();
  return { db, nodes, srv, users, line, node };
}

test('на UDP 443 ноды один протокол: с Basalt входа Hysteria2 нет, люди Basalt — на входе XHTTP', () => {
  const s = setup(), b = s.line('Москва', 'basalt'); s.line('Москва udp', 'hy2');
  const cfg = s.nodes.nodeConfig(s.node());
  assert.equal(cfg.inbounds.some((i) => i.protocol === 'hysteria'), false);
  const xh = cfg.inbounds.find((i) => i.tag === 'xh');
  assert.equal(xh.listen, `${XH_SOCK},0666`);
  assert.equal(xh.streamSettings.xhttpSettings.xPaddingBytes, PAD_ACCEPT);   // вход принимает и короткую набивку Basalt, и обычную
  assert.deepEqual(xh.settings.clients.map((c) => [c.email, c.flow]), [[`mp-1-${b}`, undefined]]);
  // и наоборот: пока на порту Hysteria2, подключение Basalt людям не выдаётся
  const h = setup({ udp: 'hy2' }); h.line('Москва', 'basalt'); h.line('Москва udp', 'hy2');
  assert.equal(h.nodes.nodeConfig(h.node()).inbounds.some((i) => i.protocol === 'hysteria'), true);
  assert.deepEqual(h.nodes.render(TPL, h.users()[0], h.srv, { basalt: true, hy2: true }).map((c) => c.remarks).filter((n) => n.startsWith('Москва')), ['Москва udp']);
});

test('подписка: Basalt только своему клиенту, HTTP/3 как Chrome и запасной путь по TCP тем же ключом', () => {
  const s = setup(), u = s.users()[0]; s.line('Москва', 'basalt');
  assert.equal(s.nodes.render(TPL, u, s.srv, {}).some((c) => c.remarks === 'Москва'), false);
  const c = s.nodes.render(TPL, u, s.srv, { basalt: true }).find((x) => x.remarks === 'Москва'), ob = c.outbounds[0], n = s.node();
  assert.deepEqual([ob.settings.vnext[0].address, ob.settings.vnext[0].port, ob.settings.vnext[0].users[0].flow], ['ru.example.ru', 443, undefined]);
  assert.deepEqual(ob.streamSettings, { network: 'xhttp', security: 'tls', tlsSettings: { serverName: 'ru.example.ru', alpn: ['h3'], fingerprint: 'chrome' }, xhttpSettings: { path: '/' + n.xhttp_path, mode: 'auto', xmux: XMUX_BASALT_NODE, xPaddingBytes: PAD_BASALT } });
  const tcp = c.basalt.tcp;
  assert.equal(tcp.settings.vnext[0].address, '203.0.113.50');
  assert.equal(tcp.settings.vnext[0].users[0].id, ob.settings.vnext[0].users[0].id);
  assert.equal(tcp.streamSettings.security, 'reality'); assert.equal(tcp.streamSettings.xhttpSettings.path, '/' + n.xhttp_path);
  assert.equal(s.nodes.linkList(u, s.srv).some((x) => x.name === 'Москва'), false);   // ссылкой Basalt не выражается
});

test('ворота: без сборки или пока не запустились подключение не выдаётся; настройки — только ноде по ключу', async () => {
  for (const o of [{ gate: false, running: false }, { running: false }]) {
    const s = setup(o); s.line('Москва', 'basalt');
    assert.equal(s.nodes.render(TPL, s.users()[0], s.srv, { basalt: true }).some((c) => c.remarks === 'Москва'), false);
  }
  const s = setup(), sent = [], h = { send: (res, code, body) => sent.push([code, String(body)]), readRaw: async () => '', ipOf: () => '203.0.113.50', changed: () => {} };
  await s.nodes.http({ method: 'GET', headers: {} }, {}, 'gate.json', h);
  assert.equal(sent[0][0], 403);
  await s.nodes.http({ method: 'GET', headers: {} }, {}, 'gate-amd64', h);
  assert.deepEqual(sent[1], [200, 'сборка ворот']);
});

test('на основном сервере: Basalt идёт на домен сервера по HTTP/3 во вход XHTTP, запасной путь — тот же вход по TCP; человек — клиент XHTTP', () => {
  const s = setup(), u = s.users()[0];
  Object.assign(s.srv, { basalt: { port: 443 }, xhttpPath: 'mainpath' });
  const kit = s.db.prepare('SELECT id FROM kits LIMIT 1').get().id;
  s.db.prepare("INSERT INTO kit_lines (kit_id, pos, name, out, via, proto) VALUES (?, 9, 'Швеция', 0, 0, 'basalt')").run(kit);
  const c = s.nodes.render(TPL, u, s.srv, { basalt: true }).find((x) => x.remarks === 'Швеция'), ob = c.outbounds[0];
  assert.deepEqual([ob.settings.vnext[0].address, ob.settings.vnext[0].port, ob.settings.vnext[0].users[0].id, ob.settings.vnext[0].users[0].flow], ['vpn.example.ru', 443, u.uuid, undefined]);
  assert.deepEqual(ob.streamSettings, { network: 'xhttp', security: 'tls', tlsSettings: { serverName: 'vpn.example.ru', alpn: ['h3'], fingerprint: 'chrome' }, xhttpSettings: { path: '/mainpath', mode: 'stream-up', xmux: XMUX_BASALT, xPaddingBytes: PAD_BASALT } });
  // запасной путь: обычный XHTTP этого сервера по TCP, тем же ключом
  const tcp = c.basalt.tcp;
  assert.deepEqual([tcp.settings.vnext[0].address, tcp.settings.vnext[0].users[0].id, tcp.streamSettings.network, tcp.streamSettings.security, tcp.streamSettings.xhttpSettings.path], ['vpn.example.ru', u.uuid, 'xhttp', 'tls', '/mainpath']);
  // в шаблоне подписки нет XHTTP — пометка остаётся, запасного пути нет
  const { xhttp, ...noXh } = TPL.outbounds;
  assert.deepEqual(s.nodes.render({ ...TPL, outbounds: noXh }, u, s.srv, { basalt: true }).find((x) => x.remarks === 'Швеция').basalt, { pad: 1 });
  // набивка первых пакетов: ворота основного сервера стоят на обоих путях — клиенту сказано об этом
  assert.equal(c.basalt.pad, 1); s.srv.basalt.pad = 2;
  assert.equal(s.nodes.render(TPL, u, s.srv, { basalt: true }).find((x) => x.remarks === 'Швеция').basalt.pad, 2);
  assert.ok(s.nodes.userKinds(u).includes('xhttp') && !s.nodes.userKinds(u).includes('basalt'));
  // ворота выключили — подключение пропало из подписки
  delete s.srv.basalt;
  assert.equal(s.nodes.render(TPL, u, s.srv, { basalt: true }).some((x) => x.remarks === 'Швеция'), false);
});

test('на основном сервере: Basalt в наборе получает ключ и правило выхода через назначенный прокси', () => {
  const s = setup(), exits = createExits({ db: s.db, log: () => {} });
  exits.migrate();
  Object.assign(s.srv, { basalt: { port: 443 }, xhttpPath: 'mainpath' });
  const kit = s.db.prepare('SELECT id FROM kits LIMIT 1').get().id;
  s.db.prepare("INSERT INTO kit_lines (kit_id, pos, name, out, via, proto) VALUES (?, 9, 'proxy', 0, 0, 'basalt')").run(kit);
  s.db.prepare("INSERT INTO exits (id, name, host, port, udp, created_at) VALUES (1, 'x', '198.51.100.1', 1080, 1, 0)").run();
  s.db.prepare('UPDATE users SET exit_id = 1, exit_fail = ? WHERE id = 1').run('direct');
  const u = s.users()[0];
  // ключ на выход есть и в конфиге Xray, и в подписке
  assert.deepEqual(s.nodes.userKeys(u).map((k) => k.email), ['mp-1-x1d']);
  const rendered = s.nodes.render(TPL, u, s.srv, { basalt: true }).find((x) => x.remarks === 'proxy');
  assert.equal(rendered.outbounds[0].settings.vnext[0].users[0].id, s.nodes.userKeys(u)[0].uuid);
  // и на этот ключ есть правило выхода: без него Xray пускал Basalt напрямую
  const groups = s.nodes.exitGroups();
  assert.deepEqual(groups.map((g) => [g.users, g.exit]), [[['mp-1-x1d'], { id: 1, fail: 'direct', udp: true }]]);
  const cfg = exits.parts({ outbounds: [{ tag: 'direct', protocol: 'freedom' }, { tag: 'block', protocol: 'blackhole' }], routing: { rules: [] }, api: { services: ['HandlerService'] } }, groups);
  assert.ok(cfg.routing.rules.some((r) => r.balancerTag === 'mp-x1-d' && r.user?.includes('mp-1-x1d')));
});

// Запасной путь Basalt по TCP идёт через ворота ноды (набивку первых пакетов снимают они), но только когда агент
// сказал, что её ворота это умеют: иначе клиенты XHTTP, пришедшие через Reality, упёрлись бы в сокет, которого нет
test('нода: Reality отдаёт клиентов XHTTP воротам, когда ворота свежие; клиенту сказано про набивку на обоих путях', () => {
  const s = setup(), u = s.users()[0]; s.line('Москва', 'basalt');
  const dest = () => s.nodes.nodeConfig(s.node()).inbounds.find((i) => i.tag === 'in').settings.fallbacks[0];
  const mark = () => s.nodes.render(TPL, u, s.srv, { basalt: true }).find((x) => x.remarks === 'Москва').basalt;
  assert.deepEqual(dest(), { dest: XH_SOCK, xver: 1 }); assert.equal(mark().pad, undefined);   // ворота прежней сборки
  s.db.prepare('UPDATE nodes SET info = ? WHERE id = 1').run(JSON.stringify({ cert: 'ru.example.ru', mirror: true, gate: true, gcap: 2 }));
  assert.deepEqual(dest(), { dest: GT_SOCK, xver: 1 }); assert.equal(mark().pad, 2);
  s.db.prepare('UPDATE nodes SET info = ? WHERE id = 1').run(JSON.stringify({ cert: 'ru.example.ru', mirror: true, gate: false, gcap: 0 }));
  assert.deepEqual(dest(), { dest: XH_SOCK, xver: 1 });   // ворота остановились — XHTTP через ноду работает как раньше
});
