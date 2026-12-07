// XHTTP с шифрованием VLESS и Vision: второй вход рядом с обычным XHTTP, его получают чужие приложения.
// Запуск: node --test --test-timeout=30000 --test-force-exit test/xhenc.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openDb } from '../server/db.mjs';
import { createExits } from '../server/exits.mjs';
import { createNodes, XH_SOCK, XHE_SOCK, XMUX, XMUX_ENC } from '../server/nodes.mjs';
import { Xray, ENC_TAG, ENC_SOCK, ENC_FLOW, encPath, encKeys } from '../server/xray.mjs';

const TPL = { version: '1', tpl: '{"remarks":"${REMARK}","outbounds":[$PROXY_OUTBOUND]}', outbounds: {
  vision: '{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"$DOMAIN","port":443,"users":[{"id":"$xray_uuid_vrv","flow":"xtls-rprx-vision","encryption":"none"}]}]},"streamSettings":{"network":"raw","security":"tls","tlsSettings":{"serverName":"$DOMAIN","fingerprint":"$fpBro"}}}',
  xhttp: '{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"$DOMAIN","port":443,"users":[{"id":"$xray_uuid_vrv","encryption":"none"}]}]},"streamSettings":{"network":"xhttp","security":"tls","tlsSettings":{"serverName":"$DOMAIN","alpn":["h2"],"fingerprint":"$fpBro"},"xhttpSettings":{"path":"/$path_xhttp","mode":"stream-up"}}}',
} };

function setup({ gcap = 3, udp = 'basalt' } = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'mp-xe-'));
  writeFileSync(join(dir, 'monolit-gate-linux-amd64'), 'сборка ворот');
  process.env.MP_GATE_DIR = dir;
  const db = openDb(join(dir, 'm.db'));
  db.prepare("INSERT INTO users (name, token, uuid, hy2, created_at) VALUES ('a', 'tok0000000000000', '11111111-1111-4111-8111-111111111111', 'h', 1)").run();
  const xray = { detect: () => ({ vision: { tag: 'v', port: 443, listen: '0.0.0.0', reality: true }, xhttp: { tag: 'x', port: 3333, listen: '127.0.0.1', path: 'mainpath' } }), addClient: async () => {}, removeClient: async () => {} };
  const exits = createExits({ db, log: () => {} });
  const users = () => db.prepare('SELECT * FROM users ORDER BY id').all();
  const srv = { name: 'main', domain: 'vpn.example.ru', fp: 'firefox', xhttpPath: 'mainpath', ports: { vision: 443 }, reality: { pub: 'P', sid: 's' } };
  const mk = () => createNodes({ db, xray, log: () => {}, dayOf: () => '2026-12-07', users, exits, server: () => srv, awg: { ready: () => false } });
  mk();
  db.prepare("INSERT INTO nodes (name, addr, key_hash, priv, pub, sid, link_uuid, created_at, domain, udp, info) VALUES ('msk', '203.0.113.50', 'k', 'p', 'NPUB', 'nsid', '22222222-2222-4222-8222-222222222222', 1, 'ru.example.ru', ?, ?)")
    .run(udp, JSON.stringify({ cert: 'ru.example.ru', mirror: true, gate: true, gcap }));
  const nodes = mk();
  const kit = db.prepare('SELECT id FROM kits LIMIT 1').get().id;
  const line = (name, proto, via = 1) => Number(db.prepare('INSERT INTO kit_lines (kit_id, pos, name, out, via, proto) VALUES (?, 9, ?, 0, ?, ?)').run(kit, name, via, proto).lastInsertRowid);
  const node = () => db.prepare('SELECT * FROM nodes WHERE id = 1').get();
  return { db, nodes, srv, users, line, node };
}

test('ключи шифрования одни на установку, путь входа — продолжение пути обычного XHTTP', () => {
  const s = setup(), k = encKeys(s.db);
  assert.match(k.dec, /^mlkem768x25519plus\.native\.600s\.[A-Za-z0-9_-]{43}$/);
  assert.match(k.enc, /^mlkem768x25519plus\.native\.0rtt\.[A-Za-z0-9_-]{43}$/);
  assert.deepEqual(encKeys(s.db), k);   // второй вызов ключей не меняет: иначе подписки людей перестали бы подходить входу
  assert.equal(encPath('abc12345'), encPath('abc12345'));
  assert.match(encPath('abc12345'), /^abc12345[0-9a-f]{4}$/);   // начинается с пути обычного входа: nginx отдаёт его туда же
});

test('нода со свежими воротами: вход с шифрованием рядом с обычным, люди те же, но с Vision', () => {
  const s = setup(), l = s.line('Москва', 'xhttp'), n = s.node(), cfg = s.nodes.nodeConfig(n);
  const xh = cfg.inbounds.find((i) => i.tag === 'xh'), xe = cfg.inbounds.find((i) => i.tag === 'xhe');
  assert.equal(xh.listen, `${XH_SOCK},0666`); assert.equal(xh.settings.decryption, 'none');   // обычный вход остался как был: старые подписки работают
  assert.equal(xe.listen, `${XHE_SOCK},0666`);
  assert.equal(xe.settings.decryption, encKeys(s.db).dec);
  assert.equal(xe.streamSettings.xhttpSettings.path, '/' + encPath(n.xhttp_path));
  assert.equal(xe.streamSettings.sockopt.acceptProxyProtocol, true);   // адрес человека приходит строкой PROXY от ворот
  assert.deepEqual(xe.settings.clients.map((c) => [c.email, c.flow, c.id]), xh.settings.clients.map((c) => [c.email, ENC_FLOW, c.id]));
  assert.deepEqual(xe.settings.clients.map((c) => c.email), [`mp-1-${l}`]);
});

test('нода со старыми воротами или без Basalt: входа с шифрованием нет, подписка прежняя', () => {
  for (const o of [{ gcap: 2 }, { udp: 'hy2' }]) {
    const s = setup(o); s.line('Москва', 'xhttp');
    assert.equal(s.nodes.nodeConfig(s.node()).inbounds.some((i) => i.tag === 'xhe'), false);
    const ob = s.nodes.render(TPL, s.users()[0], s.srv, { enc: true }).find((c) => c.remarks === 'Москва').outbounds[0];
    assert.deepEqual([ob.settings.vnext[0].users[0].encryption, ob.settings.vnext[0].users[0].flow, ob.streamSettings.xhttpSettings.mode], ['none', undefined, 'auto']);
    assert.match(s.nodes.linkList(s.users()[0], s.srv).find((x) => x.name === 'Москва').url, /encryption=none&security=reality&type=xhttp&mode=auto/);
  }
});

test('подписка через ноду: чужому приложению — вход с шифрованием и Vision, своему клиенту — обычный', () => {
  const s = setup(), u = s.users()[0]; s.line('Москва', 'xhttp'); const n = s.node(), k = encKeys(s.db);
  const ob = s.nodes.render(TPL, u, s.srv, { enc: true }).find((c) => c.remarks === 'Москва').outbounds[0], us = ob.settings.vnext[0].users[0];
  assert.deepEqual([ob.settings.vnext[0].address, ob.settings.vnext[0].port], ['203.0.113.50', 443]);
  assert.deepEqual([us.encryption, us.flow], [k.enc, ENC_FLOW]);
  assert.deepEqual(ob.streamSettings.xhttpSettings, { path: '/' + encPath(n.xhttp_path), mode: 'stream-up', xmux: XMUX_ENC });
  assert.deepEqual(XMUX_ENC, { maxConcurrency: '16-32', hMaxRequestTimes: '600-900', hMaxReusableSecs: '900-1800' });   // соединение живёт 15–30 минут
  assert.deepEqual(s.nodes.render(TPL, u, s.srv, {}).find((c) => c.remarks === 'Москва').outbounds[0].streamSettings.xhttpSettings.xmux, XMUX);   // у своего клиента срок прежний
  assert.equal(ob.streamSettings.security, 'reality');
  const own = s.nodes.render(TPL, u, s.srv, {}).find((c) => c.remarks === 'Москва').outbounds[0];
  assert.deepEqual([own.settings.vnext[0].users[0].encryption, own.settings.vnext[0].users[0].flow, own.streamSettings.xhttpSettings.path], ['none', undefined, '/' + n.xhttp_path]);
  assert.equal(own.settings.vnext[0].users[0].id, us.id);   // ключ человека на обоих входах один
  const url = s.nodes.linkList(u, s.srv).find((x) => x.name === 'Москва').url;
  assert.ok(url.includes('&extra=' + encodeURIComponent(JSON.stringify({ xmux: XMUX_ENC })) + '&'), url);
  assert.ok(url.includes(`?encryption=${k.enc}&flow=${ENC_FLOW}&security=reality&type=xhttp&mode=stream-up&path=%2F${encPath(n.xhttp_path)}&`), url);
});

test('подписка на этот сервер: вход с шифрованием, когда он есть', () => {
  const s = setup(), u = s.users()[0]; s.line('Швеция', 'xhttp', 0); const k = encKeys(s.db);
  const plain = s.nodes.render(TPL, u, s.srv, { enc: true }).find((c) => c.remarks === 'Швеция').outbounds[0];
  assert.deepEqual([plain.settings.vnext[0].users[0].encryption, plain.streamSettings.xhttpSettings.path], ['none', '/mainpath']);   // входа нет — подписка прежняя
  s.srv.xhEnc = { path: encPath('mainpath'), enc: k.enc };
  const ob = s.nodes.render(TPL, u, s.srv, { enc: true }).find((c) => c.remarks === 'Швеция').outbounds[0], us = ob.settings.vnext[0].users[0];
  assert.deepEqual([us.encryption, us.flow, ob.streamSettings.xhttpSettings.path, ob.streamSettings.xhttpSettings.mode, ob.streamSettings.security], [k.enc, ENC_FLOW, '/' + encPath('mainpath'), 'stream-up', 'tls']);
  assert.deepEqual(ob.streamSettings.xhttpSettings.xmux, XMUX_ENC);
  const own = s.nodes.render(TPL, u, s.srv, {}).find((c) => c.remarks === 'Швеция').outbounds[0];
  assert.equal(own.streamSettings.xhttpSettings.xmux, undefined);   // обычный вход этого сервера — как в шаблоне
  assert.deepEqual([own.settings.vnext[0].users[0].encryption, own.settings.vnext[0].users[0].flow, own.streamSettings.xhttpSettings.path], ['none', undefined, '/mainpath']);
  const url = s.nodes.linkList(u, s.srv).find((x) => x.name === 'Швеция').url;
  assert.ok(url.includes(`?encryption=${k.enc}&flow=${ENC_FLOW}&security=tls&type=xhttp&mode=stream-up&path=%2F${encPath('mainpath')}&extra=${encodeURIComponent(JSON.stringify({ xmux: XMUX_ENC }))}&`), url);
});

test('конфиг Xray: вход с шифрованием не считается обычным XHTTP и получает тех же людей с Vision', () => {
  const x = new Xray({ bin: 'xray', config: 'нет', api: '127.0.0.1:1' });
  const cfg = { inbounds: [
    { tag: ENC_TAG, listen: ENC_SOCK + ',0666', protocol: 'vless', settings: { clients: [], decryption: 'd' }, streamSettings: { network: 'xhttp', xhttpSettings: { path: '/' + encPath('mainpath') } } },
    { tag: 'x', listen: '127.0.0.1', port: 3333, protocol: 'vless', settings: { clients: [{ id: 'чужой', email: 'someone' }], decryption: 'none' }, streamSettings: { network: 'xhttp', xhttpSettings: { path: '/mainpath' } } },
  ] };
  const d = x.detect(cfg);
  assert.deepEqual([d.xhttp.tag, d.xhttp.path], ['x', 'mainpath']);   // вход с шифрованием стоит первым, но обычным не считается
  assert.deepEqual(d.xhEnc, { tag: ENC_TAG, listen: ENC_SOCK + ',0666', path: encPath('mainpath') });
  const out = x.fillUsers(cfg, [{ id: 7, uuid: 'u-7', hy2: 'h' }], ['xhttp']);
  assert.deepEqual(out.inbounds[1].settings.clients, [{ id: 'чужой', email: 'someone' }, { id: 'u-7', email: 'mp-7', level: 0 }]);
  assert.deepEqual(out.inbounds[0].settings.clients, [{ id: 'u-7', email: 'mp-7', level: 0, flow: ENC_FLOW }]);   // чужого клиента на свой вход не переносим
  assert.equal(out.inbounds[0].settings.decryption, 'd');
});
