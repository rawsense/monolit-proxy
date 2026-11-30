// XHTTP внутри Reality: вход ноды, подписка через ноду и связь моста со следующим сервером.
// Зачем: Vision открывает по соединению на каждое соединение приложения (25–27 к мосту против 3 у сайта), XHTTP с xmux — одно-два.
// Запуск: node --test --test-timeout=30000 --test-force-exit test/xhttp.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openDb } from '../server/db.mjs';
import { createExits } from '../server/exits.mjs';
import { createNodes, XH_SOCK, XMUX } from '../server/nodes.mjs';
import { Xray, LINK_XH_TAG } from '../server/xray.mjs';

const K = { pub: 'PUBKEY', sid: 'abcd1234' };
const TPL = { version: '1', tpl: '{"remarks":"${REMARK}","outbounds":[$PROXY_OUTBOUND]}', outbounds: {
  vision: '{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"$DOMAIN","port":443,"users":[{"id":"$xray_uuid_vrv","flow":"xtls-rprx-vision","encryption":"none"}]}]},"streamSettings":{"network":"raw","security":"tls","tlsSettings":{"serverName":"$DOMAIN","fingerprint":"$fpBro"}}}' } };

function setup({ linkXh = '', reality = K } = {}) {
  const db = openDb(join(mkdtempSync(join(tmpdir(), 'mp-xh-')), 'm.db'));
  db.prepare("INSERT INTO users (name, token, uuid, hy2, created_at) VALUES ('a', 'tok0000000000000', '11111111-1111-4111-8111-111111111111', 'h', 1)").run();
  const vision = { tag: 'vsRAWtlsVISION', port: 443, listen: '0.0.0.0', reality: !!reality }, added = [];
  const xray = { detect: () => ({ vision, ...(linkXh ? { linkXh: { tag: LINK_XH_TAG, path: linkXh } } : {}) }), addClient: async (k, c) => { added.push([k, c]) }, removeClient: async () => {} };
  const exits = createExits({ db, log: () => {} });
  const users = () => db.prepare('SELECT * FROM users ORDER BY id').all();
  const srv = { name: 'main', domain: 'vpn.example.ru', fp: 'chrome', xhttpPath: '', linkXh, ports: { vision: 443 }, reality };
  // модуль заводит таблицы, потом ноды, потом запуск заново: миграция раздаёт им пути XHTTP
  const mk = () => createNodes({ db, xray, log: () => {}, dayOf: () => '2026-11-30', users, exits, server: () => srv, awg: { ready: () => false } });
  mk();
  db.prepare("INSERT INTO nodes (name, addr, key_hash, priv, pub, sid, link_uuid, created_at) VALUES ('msk', '203.0.113.50', 'k', 'p', 'NPUB', 'nsid', '22222222-2222-4222-8222-222222222222', 1)").run();
  db.prepare("INSERT INTO nodes (name, addr, key_hash, priv, pub, sid, link_uuid, created_at) VALUES ('se', '198.51.100.7', 'k', 'p', 'SPUB', 'ssid', '33333333-3333-4333-8333-333333333333', 1)").run();
  const nodes = mk();
  exits.migrate?.();
  const kit = db.prepare('SELECT id FROM kits LIMIT 1').get().id;
  const line = (name, out, via, proto) => Number(db.prepare('INSERT INTO kit_lines (kit_id, pos, name, out, via, proto) VALUES (?, 9, ?, ?, ?, ?)').run(kit, name, out, via, proto).lastInsertRowid);
  const node = (id) => db.prepare('SELECT * FROM nodes WHERE id = ?').get(id);
  return { db, nodes, srv, users, line, node, added };
}

test('у каждой ноды свой путь XHTTP, и у новых тоже', () => {
  const s = setup(), a = s.node(1).xhttp_path, b = s.node(2).xhttp_path;
  assert.match(a, /^[a-z0-9]{6,}$/); assert.match(b, /^[a-z0-9]{6,}$/); assert.notEqual(a, b);
});

test('вход ноды: XHTTP на внутреннем сокете, Reality отдаёт ему своих клиентов не с Vision', () => {
  const s = setup(), l = s.line('Москва XHTTP', 0, 1, 'xhttp'), r = s.line('Москва Reality', 0, 1, 'reality');
  const cfg = s.nodes.nodeConfig(s.node(1));
  const inn = cfg.inbounds.find((i) => i.tag === 'in'), xh = cfg.inbounds.find((i) => i.tag === 'xh');
  // адрес человека доходит до входа XHTTP строкой PROXY: без неё устройством у всех был 0.0.0.0
  assert.deepEqual(inn.settings.fallbacks, [{ dest: XH_SOCK, xver: 1 }]);
  assert.equal(xh.streamSettings.sockopt.acceptProxyProtocol, true);
  assert.equal(inn.port, 443);
  assert.equal(xh.listen, `${XH_SOCK},0666`); assert.equal(xh.port, undefined);   // наружу ничего нового
  assert.deepEqual(xh.streamSettings, { network: 'xhttp', xhttpSettings: { path: '/' + s.node(1).xhttp_path, xPaddingBytes: '8-1000' }, sockopt: { acceptProxyProtocol: true } });
  // человек на XHTTP — без flow и только на входе XHTTP, на Reality — как раньше
  assert.deepEqual(xh.settings.clients.map((c) => [c.email, c.flow]), [[`mp-1-${l}`, undefined]]);
  assert.deepEqual(inn.settings.clients.map((c) => [c.email, c.flow]), [[`mp-1-${r}`, 'xtls-rprx-vision']]);
  // обоих ведут на основной сервер
  const rule = cfg.routing.rules.find((x) => x.outboundTag === 'to-0');
  assert.deepEqual(rule.user.sort(), [`mp-1-${l}`, `mp-1-${r}`].sort());
});

test('Hysteria2 в подписке получает только monolit client', () => {
  const s = setup(), u = s.users()[0];
  s.db.prepare("UPDATE nodes SET domain = 'ru.example.ru', info = ? WHERE id = 1").run(JSON.stringify({ cert: 'ru.example.ru' }));
  s.line('Москва udp', 0, 1, 'hy2'); s.line('Москва Reality', 0, 1, 'reality');
  const tpl = { ...TPL, outbounds: { ...TPL.outbounds, hy2: '{"tag":"proxy","protocol":"hysteria","settings":{"address":"$DOMAIN","port":443,"version":2},"streamSettings":{"network":"hysteria","security":"tls","tlsSettings":{"serverName":"$DOMAIN","alpn":["h3"]},"hysteriaSettings":{"version":2,"auth":"$xray_shortIds_vrv"}}}' } };
  const names = (opts) => s.nodes.render(tpl, u, s.srv, opts).map((c) => c.remarks);
  assert.ok(names({ hy2: true }).includes('Москва udp'), 'своему клиенту не выдана: ' + names({ hy2: true }));
  assert.deepEqual(names({}), names({ hy2: true }).filter((n) => n !== 'Москва udp'));
  assert.ok(names({}).includes('Москва Reality'));
});

test('подписка через ноду: XHTTP внутри Reality ноды, соединения переиспользуются', () => {
  const s = setup(), l = s.line('Москва XHTTP', 0, 1, 'xhttp'), u = s.users()[0];
  const ob = s.nodes.render(TPL, u, s.srv).find((c) => c.remarks === 'Москва XHTTP').outbounds[0];
  assert.deepEqual(ob.settings.vnext[0].address, '203.0.113.50');
  assert.equal(ob.settings.vnext[0].users[0].flow, undefined);
  assert.deepEqual(ob.streamSettings, { network: 'xhttp', security: 'reality', realitySettings: { serverName: 'ya.ru', fingerprint: 'chrome', publicKey: 'NPUB', shortId: 'nsid' },
    xhttpSettings: { path: '/' + s.node(1).xhttp_path, mode: 'auto', xmux: XMUX } });
  assert.notEqual(XMUX.maxConcurrency, '1');
  const link = s.nodes.linkList(u, s.srv).find((x) => x.name === 'Москва XHTTP');
  assert.equal(link.proto, 'XHTTP');
  const q = new URL(link.url).searchParams;
  assert.equal(q.get('security'), 'reality'); assert.equal(q.get('type'), 'xhttp'); assert.equal(q.get('path'), '/' + s.node(1).xhttp_path);
  assert.equal(q.get('pbk'), 'NPUB'); assert.equal(q.get('sid'), 'nsid'); assert.equal(q.get('fp'), 'chrome');
  assert.deepEqual(JSON.parse(q.get('extra')), { xmux: XMUX });
  assert.equal(s.nodes.usable(s.db.prepare('SELECT * FROM kit_lines WHERE id = ?').get(l)), true);   // домен ноде не нужен
});

test('связь моста с сервером: XHTTP, если сервер его принимает, иначе Vision как раньше', () => {
  const was = setup(); was.line('через мост', 0, 1, 'reality');
  const old = was.nodes.nodeConfig(was.node(1)).outbounds.find((o) => o.tag === 'to-0');
  assert.equal(old.streamSettings.network, 'raw'); assert.equal(old.settings.vnext[0].users[0].flow, 'xtls-rprx-vision');

  const s = setup({ linkXh: 'lnk123' }); s.line('через мост', 0, 1, 'reality');
  const ob = s.nodes.nodeConfig(s.node(1)).outbounds.find((o) => o.tag === 'to-0');
  assert.deepEqual(ob.settings.vnext[0], { address: 'vpn.example.ru', port: 443, users: [{ id: '22222222-2222-4222-8222-222222222222', encryption: 'none' }] });
  assert.deepEqual(ob.streamSettings, { network: 'xhttp', security: 'reality', realitySettings: { serverName: 'vpn.example.ru', fingerprint: 'chrome', publicKey: 'PUBKEY', shortId: 'abcd1234' },
    xhttpSettings: { path: '/lnk123', mode: 'auto', xmux: XMUX } });
  // без Reality на сервере вход мостов не работает — остаётся Vision
  const t = setup({ linkXh: 'lnk123', reality: null }); t.line('через мост', 0, 1, 'reality');
  assert.equal(t.nodes.nodeConfig(t.node(1)).outbounds.find((o) => o.tag === 'to-0').streamSettings.security, 'tls');
});

test('нода через ноду: XHTTP на обеих сторонах, ключ ноды-моста есть на входе XHTTP следующей', () => {
  const s = setup(); s.line('Швеция через Москву', 2, 1, 'reality');
  const ob = s.nodes.nodeConfig(s.node(1)).outbounds.find((o) => o.tag === 'to-2');
  assert.equal(ob.streamSettings.network, 'xhttp'); assert.equal(ob.streamSettings.xhttpSettings.path, '/' + s.node(2).xhttp_path);
  assert.equal(ob.settings.vnext[0].address, '198.51.100.7'); assert.equal(ob.settings.vnext[0].users[0].flow, undefined);
  const xh = s.nodes.nodeConfig(s.node(2)).inbounds.find((i) => i.tag === 'xh');
  assert.ok(xh.settings.clients.some((c) => c.id === '22222222-2222-4222-8222-222222222222' && c.email === 'mpn-1' && !c.flow));
});

test('основной сервер: ключи нод попадают на вход мостов без flow', async () => {
  const s = setup({ linkXh: 'lnk123' }); s.line('через мост', 0, 1, 'reality');
  const x = new Xray({}); x.linkClients = s.nodes.linkClients;
  const cfg = { inbounds: [{ tag: 'vsRAWtlsVISION', protocol: 'vless', port: 443, streamSettings: { network: 'raw', security: 'reality' }, settings: { clients: [] } },
    { tag: LINK_XH_TAG, listen: '/dev/shm/x.sock,0666', protocol: 'vless', settings: { clients: [{ id: 'чужой', email: 'someone' }] }, streamSettings: { network: 'xhttp', xhttpSettings: { path: '/lnk123' } } }] };
  const out = x.fillUsers(cfg, s.users(), ['vision']);
  const lx = out.inbounds.find((i) => i.tag === LINK_XH_TAG);
  assert.deepEqual(lx.settings.clients.map((c) => [c.email, c.flow]).sort(), [['mpn-1', undefined], ['mpn-2', undefined], ['someone', undefined]]);
  assert.equal(x.detect(out).linkXh.path, 'lnk123'); assert.equal(x.detect(out).xhttp, null);
  await s.nodes.ensureLinks();
  assert.ok(s.added.some(([k, c]) => k === 'linkXh' && c.email === 'mpn-1' && !c.flow));
});

test('нода с доменом: Vision наружу и Hysteria2 — только когда через неё есть такие подключения', () => {
  const s = setup();
  s.db.prepare("UPDATE nodes SET domain = 'ru.example.ru', info = ? WHERE id = 1").run(JSON.stringify({ cert: 'ru.example.ru' }));
  s.line('Москва Reality', 0, 1, 'reality');
  let cfg = s.nodes.nodeConfig(s.node(1));
  assert.equal(cfg.inbounds.find((i) => i.tag === 'vision').listen, '127.0.0.1');   // остаётся сайтом Reality, наружу не смотрит
  assert.equal(cfg.inbounds.find((i) => i.tag === 'in').streamSettings.realitySettings.dest, '127.0.0.1:8443');
  assert.equal(cfg.inbounds.some((i) => i.tag === 'hy2'), false);
  s.line('Москва Vision', 0, 1, 'vision'); s.line('Москва Hysteria2', 0, 1, 'hy2');
  cfg = s.nodes.nodeConfig(s.node(1));
  assert.equal(cfg.inbounds.find((i) => i.tag === 'vision').listen, '0.0.0.0');
  assert.equal(cfg.inbounds.find((i) => i.tag === 'hy2').port, 443);
  // без страницы на ноде маскировки нет; со страницей посторонний по HTTP/3 получает её, а не 404 от Hysteria2
  assert.equal(cfg.inbounds.find((i) => i.tag === 'hy2').streamSettings.hysteriaSettings.masquerade, undefined);
  s.db.prepare('UPDATE nodes SET info = ? WHERE id = 1').run(JSON.stringify({ cert: 'ru.example.ru', mirror: true }));
  assert.deepEqual(s.nodes.nodeConfig(s.node(1)).inbounds.find((i) => i.tag === 'hy2').streamSettings.hysteriaSettings.masquerade, { type: 'proxy', url: 'http://127.0.0.1:8081', rewriteHost: false });
});

test('агент ноды ходит на основной сервер через туннель: вход на 127.0.0.1 и выход к серверу её же ключом', () => {
  const s = setup({ linkXh: 'lnk123' });
  const cfg = s.nodes.nodeConfig(s.node(1));
  const inb = cfg.inbounds.find((i) => i.tag === 'agent');
  assert.deepEqual([inb.listen, inb.port, inb.protocol], ['127.0.0.1', 10086, 'mixed']);
  const ob = cfg.outbounds.find((o) => o.tag === 'agent');
  assert.equal(ob.settings.vnext[0].address, 'vpn.example.ru'); assert.equal(ob.settings.vnext[0].users[0].id, '22222222-2222-4222-8222-222222222222');
  assert.equal(ob.streamSettings.network, 'xhttp');
  assert.deepEqual(cfg.routing.rules[0], { inboundTag: ['agent'], outboundTag: 'agent' });   // раньше правила «частные адреса — в блок»
});

test('сайт ноды: HTTP/2, только когда агент сказал, что страница его умеет', () => {
  const s = setup();
  const site = (info) => {
    s.db.prepare("UPDATE nodes SET domain = 'ru.example.ru', info = ? WHERE id = 1").run(JSON.stringify(info));
    const v = s.nodes.nodeConfig(s.node(1)).inbounds.find((i) => i.tag === 'vision');
    return [v.streamSettings.tlsSettings.alpn, v.settings.fallbacks];
  };
  assert.deepEqual(site({ cert: 'ru.example.ru' }), [['http/1.1'], [{ dest: 8081 }]]);
  assert.deepEqual(site({ cert: 'ru.example.ru', h2: true }), [['h2', 'http/1.1'], [{ alpn: 'h2', dest: 8082 }, { dest: 8081 }]]);
});

test('ссылки на подписки раздаются через ноду со своей страницей; без такой ноды — через основной сервер', () => {
  const s = setup();
  assert.equal(s.nodes.subHost(), '');   // домена и страницы у ноды нет
  s.db.prepare("UPDATE nodes SET domain = 'ru.example.ru', info = ? WHERE id = 1").run(JSON.stringify({ cert: 'ru.example.ru' }));
  assert.equal(s.nodes.subHost(), '');   // сертификат есть, страницы нет
  s.db.prepare('UPDATE nodes SET info = ?, seen_at = 1 WHERE id = 1').run(JSON.stringify({ cert: 'ru.example.ru', mirror: 1 }));
  assert.equal(s.nodes.subHost(), 'ru.example.ru');   // и не зависит от того, давно ли нода выходила на связь
});

test('адрес ссылки на подписку у набора: сам, основной сервер или выбранная нода; нода без страницы — правило по умолчанию', () => {
  const s = setup();
  s.db.prepare("UPDATE nodes SET domain = 'ru.example.ru', info = ? WHERE id = 1").run(JSON.stringify({ cert: 'ru.example.ru', mirror: 1 }));
  assert.equal(s.nodes.subHost({ sub_via: '' }), 'ru.example.ru');
  assert.equal(s.nodes.subHost({ sub_via: '0' }), '');                // основной сервер
  assert.equal(s.nodes.subHost({ sub_via: '1' }), 'ru.example.ru');
  assert.equal(s.nodes.subHost({ sub_via: '99' }), 'ru.example.ru');   // такой ноды нет
  s.db.prepare('UPDATE nodes SET info = ? WHERE id = 1').run(JSON.stringify({ cert: 'ru.example.ru' }));
  assert.equal(s.nodes.subHost({ sub_via: '1' }), '');                 // страницы не стало: ссылка не ведёт в никуда
});
