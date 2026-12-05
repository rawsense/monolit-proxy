// Адрес этого сервера как строка в списке серверов: в наборе выбирается как сервер, клиент идёт на этот IP,
// снаружи на адресе открыто только то, что отмечено.
// Запуск: node --test --test-timeout=30000 --test-force-exit test/srvaddr.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createExits } from '../server/exits.mjs';
import { createNodes } from '../server/nodes.mjs';
import { createGuard, guardCmd, addrsCmd } from '../server/guard.mjs';
import { openDb } from '../server/db.mjs';
import { inList } from '../server/watch.mjs';

const TPL = { version: '1', tpl: '{"remarks":"${REMARK}","outbounds":[$PROXY_OUTBOUND]}', outbounds: {
  vision: '{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"$DOMAIN","port":443,"users":[{"id":"$xray_uuid_vrv","flow":"xtls-rprx-vision","encryption":"none"}]}]},"streamSettings":{"network":"raw","security":"tls","tlsSettings":{"serverName":"$DOMAIN","fingerprint":"$fpBro"}}}',
  xhttp: '{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"$DOMAIN","port":443,"users":[{"id":"$xray_uuid_vrv","encryption":"none"}]}]},"streamSettings":{"network":"xhttp","security":"tls","tlsSettings":{"serverName":"$DOMAIN","fingerprint":"$fpBro"},"xhttpSettings":{"path":"/p"}}}',
  hy2: '{"tag":"proxy","protocol":"hysteria","settings":{"version":2,"address":"$DOMAIN","port":443},"streamSettings":{"network":"hysteria","security":"tls","tlsSettings":{"serverName":"$DOMAIN"},"hysteriaSettings":{"version":2,"auth":"$xray_shortIds_vrv"}}}' } };
const MAIN = '203.0.113.7', EXTRA = '203.0.113.19', THIRD = '203.0.113.20';

function setup({ ips = [MAIN, EXTRA, THIRD], laveIp = '', fwCode = 0, bind = '', reality = null, more = {}, laveSet = false } = {}) {
  const db = openDb(':memory:'), calls = [], sets = [];
  const d = { vision: { tag: 'v', port: 443, listen: '0.0.0.0' }, xhttp: { tag: 'x', port: 443, path: 'p' }, hy2: { tag: 'h', port: 443 } };
  const xray = { detect: () => d, addClient: async () => {}, removeClient: async () => {} };
  const exits = createExits({ db, log: () => {} });
  const users = () => db.prepare('SELECT * FROM users ORDER BY id').all();
  const srv = { name: 'main', domain: 'vpn.example.ru', fp: 'firefox', xhttpPath: 'p', ports: { vision: 443, hy2: 443, xhttp: 443 }, basalt: { port: 443 }, reality };
  const lave = { ready: () => true, conf: () => ({ port: 58061, ip: laveIp }), outbound: () => ({ tag: 'proxy', protocol: 'hysteria', settings: { address: laveIp || srv.domain, port: 58061, version: 2 }, streamSettings: { security: 'tls', tlsSettings: { serverName: 'lave' } } }), needStocks: () => {},
    ...(laveSet ? { set: async ({ ip }) => { laveIp = ip; sets.push(ip); return { ok: true } } } : {}) };
  const nodes = createNodes({ db, xray, log: () => {}, dayOf: () => '2026-12-04', users, exits, server: () => srv, awg: { ready: () => false }, lave, net: () => ({ ips, main: [MAIN], bind }) });
  exits.migrate?.();
  const st = { guard_on: '1', guard_ips: '198.51.100.20' };
  const guard = createGuard({ get: (k) => st[k], set: (k, v) => { st[k] = v }, agent: async (c) => { calls.push(c); return { code: fwCode, out: fwCode ? 'iptables: таблица mangle недоступна' : '' } },
    ports: () => [443, 58061], nodes: () => [], own: () => new Set([MAIN]), addrs: () => nodes.fwAddrs() });
  db.prepare("INSERT INTO users (name, token, uuid, hy2, created_at) VALUES ('a', 'tok0000000000000', '11111111-1111-4111-8111-111111111111', 'h', 1)").run();
  const kit = db.prepare('SELECT id FROM kits LIMIT 1').get().id;
  db.prepare('DELETE FROM kit_lines').run();
  const api = async (method, path, body = {}) => { let r; await nodes.api({ method }, {}, path, { readBody: async () => body, json: (res, code, o) => { r = { code, body: o } }, state: () => nodes.state(), sync: async () => {}, look: async () => {}, firewall: () => guard.apply(true), ...more }); return r };
  return { db, nodes, srv, users, kit, api, calls, guard, sets };
}
const lines = (s) => s.nodes.state().kits[0].lines;

test('добавить можно только свободный адрес сервера: не основной, не занятый, не чужой', async () => {
  const s = setup();
  assert.deepEqual(s.nodes.state().free_ips, [EXTRA, THIRD]);
  assert.equal((await s.api('POST', '/api/nodes', { kind: 'addr', ip: MAIN })).code, 400);
  assert.equal((await s.api('POST', '/api/nodes', { kind: 'addr', ip: '198.51.100.1' })).code, 400);
  const r = await s.api('POST', '/api/nodes', { kind: 'addr', ip: EXTRA, name: 'Швеция 2' });
  assert.equal(r.code, 200);
  assert.deepEqual(s.nodes.state().addrs.map((a) => [a.name, a.addr, a.protos, a.live]), [['Швеция 2', EXTRA, [], true]]);
  assert.deepEqual(s.nodes.state().free_ips, [THIRD]);
  assert.equal((await s.api('POST', '/api/nodes', { kind: 'addr', ip: EXTRA })).code, 400, 'второй раз тот же адрес');
  assert.deepEqual(s.nodes.state().nodes, [], 'адрес не нода: в списке нод его нет');
  assert.deepEqual(s.nodes.all(), []);
});

test('подключение на адресе: клиент идёт на его IP, имя сайта прежнее; Basalt приходит вместе с запасным путём по TCP', async () => {
  const s = setup(), id = (await s.api('POST', '/api/nodes', { kind: 'addr', ip: EXTRA, name: 'Швеция 2' })).body.node;
  assert.equal((await s.api('POST', `/api/kits/${s.kit}/lines`, { out: id, proto: 'basalt' })).code, 400, 'на адресе ещё ничего не включено');
  await s.api('PATCH', `/api/nodes/${id}`, { protos: ['basalt', 'vision'] });
  assert.equal((await s.api('POST', `/api/kits/${s.kit}/lines`, { out: id, proto: 'basalt' })).code, 200);
  assert.equal((await s.api('POST', `/api/kits/${s.kit}/lines`, { out: id, proto: 'vision' })).code, 200);
  assert.equal((await s.api('POST', `/api/kits/${s.kit}/lines`, { out: 0, proto: 'vision' })).code, 200);
  assert.deepEqual(lines(s).map((l) => [l.name, l.proto, l.problem]), [['Швеция 2 Basalt', 'basalt', ''], ['Швеция 2 Vision', 'vision', ''], ['main Vision', 'vision', '']]);
  const u = s.users()[0], cfg = s.nodes.render(TPL, u, s.srv, { basalt: true, hy2: true });
  assert.equal(cfg.length, 3);
  const [b, v, m] = cfg.map((c) => c.outbounds.find((o) => o.settings?.vnext));
  assert.equal(b.settings.vnext[0].address, EXTRA); assert.equal(b.streamSettings.tlsSettings.serverName, 'vpn.example.ru');
  assert.equal(cfg[0].basalt.tcp.settings.vnext[0].address, EXTRA, 'Basalt — это и запасной путь по TCP, без отдельного XHTTP');
  assert.deepEqual(s.nodes.fwAddrs(), [{ ip: EXTRA, tcp: [443, 80], udp: [443], open: true }], 'защита по UDP на новом адресе снята сразу');
  assert.equal(v.settings.vnext[0].address, EXTRA); assert.equal(v.streamSettings.tlsSettings.serverName, 'vpn.example.ru');
  assert.equal(m.settings.vnext[0].address, 'vpn.example.ru', 'подключение самого сервера не тронуто');
  assert.deepEqual(s.nodes.userKinds(u), ['vision', 'xhttp'], 'входы — те же, что у сервера: Basalt ходит во вход XHTTP');
  const links = s.nodes.links(u, s.srv);
  assert.match(links[0], new RegExp(`@${EXTRA.replaceAll('.', '\\.')}:443\\?.*sni=vpn\\.example\\.ru`)); assert.match(links[1], /@vpn\.example\.ru:443/);
});

test('входы слушают свой адрес («Второй IP») — порты дополнительного адреса пробрасываются на него; Lave со своим портом — нет', async () => {
  const s = setup({ bind: MAIN }), id = (await s.api('POST', '/api/nodes', { kind: 'addr', ip: EXTRA, name: 'Швеция 2' })).body.node;
  await s.api('PATCH', `/api/nodes/${id}`, { protos: ['basalt', 'lave'] });
  assert.deepEqual(s.nodes.fwAddrs(), [{ ip: EXTRA, tcp: [443, 80], udp: [443, 58061], open: true, to: MAIN, ftcp: [443], fudp: [443] }]);
  assert.equal(addrsCmd(s.nodes.fwAddrs()), `addrs ${EXTRA}:443,80:443,58061:${MAIN}:443:443`);
  await s.api('PATCH', `/api/nodes/${id}`, { protos: ['lave'] });
  assert.equal(addrsCmd(s.nodes.fwAddrs()), `addrs ${EXTRA}:-:58061`, 'пробрасывать нечего');
});

test('протокол на адресе выключили или адрес пропал с сервера — подключение не выдаётся и объясняет почему', async () => {
  const ips = [MAIN, EXTRA], s = setup({ ips }), id = (await s.api('POST', '/api/nodes', { kind: 'addr', ip: EXTRA, name: 'Швеция 2' })).body.node;
  await s.api('PATCH', `/api/nodes/${id}`, { protos: ['hy2'] });
  await s.api('POST', `/api/kits/${s.kit}/lines`, { out: id, proto: 'hy2' });
  const u = s.users()[0];
  assert.equal(s.nodes.render(TPL, u, s.srv, { hy2: true })[0].outbounds[0].settings.address, EXTRA);
  await s.api('PATCH', `/api/nodes/${id}`, { protos: ['vision'] });
  assert.match(lines(s)[0].problem, /Hysteria2 выключен/); assert.equal(s.nodes.render(TPL, u, s.srv, { hy2: true }).length, 0);
  await s.api('PATCH', `/api/nodes/${id}`, { protos: ['hy2'] });
  ips.pop();
  assert.match(lines(s)[0].problem, /больше нет на сервере/); assert.equal(s.nodes.state().addrs[0].live, false);
});

test('мостом адрес быть не может, и мост к адресу не ставится', async () => {
  const s = setup(), id = (await s.api('POST', '/api/nodes', { kind: 'addr', ip: EXTRA })).body.node;
  await s.api('PATCH', `/api/nodes/${id}`, { protos: ['vision'] });
  s.db.prepare("INSERT INTO nodes (name, addr, key_hash, priv, pub, sid, link_uuid, created_at) VALUES ('msk', '203.0.113.50', 'k', 'p', 'P', 's', '22222222-2222-4222-8222-222222222222', 1)").run();
  const node = s.db.prepare("SELECT id FROM nodes WHERE kind = ''").get().id;
  assert.match((await s.api('POST', `/api/kits/${s.kit}/lines`, { out: 0, via: id, proto: 'reality' })).body.error, /только нода/);
  assert.match((await s.api('POST', `/api/kits/${s.kit}/lines`, { out: id, via: node, proto: 'reality' })).body.error, /мост не нужен/);
});

test('файрвол: на адресе открыты только порты отмеченных протоколов; порт службы, привязанной к адресу, открыт всегда', async () => {
  const s = setup({ laveIp: EXTRA }), id = (await s.api('POST', '/api/nodes', { kind: 'addr', ip: EXTRA })).body.node;
  assert.deepEqual(s.nodes.fwAddrs(), [{ ip: EXTRA, tcp: [], udp: [58061], open: true }], 'Lave сидит на этом адресе своей настройкой');
  assert.equal(s.calls[0], `addrs ${EXTRA}:-:58061`);
  await s.api('PATCH', `/api/nodes/${id}`, { protos: ['basalt', 'xhttp'], open: true });
  assert.deepEqual(s.nodes.fwAddrs(), [{ ip: EXTRA, tcp: [443, 80], udp: [443, 58061], open: true }]);
  assert.equal(s.calls.at(-2), `addrs ${EXTRA}:443,80:443,58061`);
  assert.equal(s.calls.at(-1), `guard 443,58061 198.51.100.20 ${EXTRA}`, 'вход по UDP на этот адрес открыт всем');
  await s.api('DELETE', `/api/nodes/${id}`);
  assert.equal(s.calls.at(-2), 'addrs off'); assert.equal(s.calls.at(-1), 'guard 443,58061 198.51.100.20');
  assert.deepEqual(s.nodes.state().addrs, []);
});

test('помощник не поставил правила — адрес не добавляется и настройки не меняются', async () => {
  const s = setup({ fwCode: 1 });
  const r = await s.api('POST', '/api/nodes', { kind: 'addr', ip: EXTRA });
  assert.equal(r.code, 400); assert.match(r.body.error, /mangle/);
  assert.deepEqual(s.nodes.state().addrs, []);
});

test('команды помощнику', () => {
  assert.equal(addrsCmd([]), 'addrs off');
  assert.equal(addrsCmd([{ ip: '203.0.113.19', tcp: [443, 8443], udp: [] }, { ip: 'нет', tcp: [1] }, { ip: '203.0.113.20', udp: [51820, 51820] }]), 'addrs 203.0.113.19:443,8443:-+203.0.113.20:-:51820');
  assert.equal(guardCmd({ on: true, ips: ['198.51.100.20'], ports: [443], open: ['203.0.113.19', '10.0.0.0/8'] }), 'guard 443 198.51.100.20 203.0.113.19');
  assert.equal(guardCmd({ on: false, ips: ['198.51.100.20'], ports: [443], open: ['203.0.113.19'] }), 'guard off');
});

test('своё имя сайта у адреса: запись в Cloudflare, сертификат, имя в подписке; Hysteria2 остаётся с именем сервера', async () => {
  const cfCalls = [], certs = [];
  const more = { cf: { on: () => true, setA: async (d, ip) => { if (d.endsWith('.чужой.ru') || d === 'x.other.ru') throw new Error('Токен не видит зону домена ' + d); cfCalls.push(d + '=' + ip) } },
    resolve: async (d) => d === 'x.other.ru' ? ['198.51.100.1'] : [], addrDomains: async (list, fresh) => { certs.push([list.join(','), fresh]); return fresh === 'bad.example.ru' ? 'Сертификат для bad.example.ru не выпущен' : '' } };
  const s = setup({ reality: { pub: 'PUB', sid: 'ab' }, more }), id = (await s.api('POST', '/api/nodes', { kind: 'addr', ip: EXTRA, name: 'Швеция 2' })).body.node;
  assert.deepEqual(s.nodes.state().addr_domain, { can: true, cf: false });
  await s.api('PATCH', `/api/nodes/${id}`, { protos: ['vision', 'hy2'] });
  assert.equal((await s.api('PATCH', `/api/nodes/${id}`, { domain: 'vpn.example.ru' })).code, 400, 'домен самого сервера занят');
  assert.equal((await s.api('PATCH', `/api/nodes/${id}`, { domain: 'нет' })).code, 400);
  const far = await s.api('PATCH', `/api/nodes/${id}`, { domain: 'x.other.ru' });
  assert.equal(far.code, 400); assert.match(far.body.error, /должна указывать на 203.0.113.19, сейчас там 198.51.100.1/, 'зона не наша и запись смотрит не туда');
  const bad = await s.api('PATCH', `/api/nodes/${id}`, { domain: 'bad.example.ru' });
  assert.equal(bad.code, 400); assert.equal(s.nodes.state().addrs[0].domain, '', 'сертификат не вышел — имя не записано');
  assert.equal(s.nodes.fwAddrs()[0].tcp.includes(80), true);
  assert.equal((await s.api('PATCH', `/api/nodes/${id}`, { domain: 'SE2.Example.ru ' })).code, 200);
  assert.deepEqual(cfCalls, ['bad.example.ru=' + EXTRA, 'se2.example.ru=' + EXTRA]); assert.deepEqual(certs.at(-1), ['se2.example.ru', 'se2.example.ru']);
  assert.equal(s.nodes.state().addrs[0].domain, 'se2.example.ru');
  assert.deepEqual(s.nodes.state().sub_hosts, [{ id, name: 'Швеция 2', host: 'se2.example.ru' }], 'ссылку на подписку можно вести через имя адреса');
  assert.equal((await s.api('PATCH', `/api/kits/${s.kit}`, { sub_via: String(id) })).code, 200); assert.equal(s.nodes.subHost(s.nodes.kitOf(s.users()[0])), 'se2.example.ru');
  await s.api('POST', `/api/kits/${s.kit}/lines`, { out: id, proto: 'vision' }); await s.api('POST', `/api/kits/${s.kit}/lines`, { out: id, proto: 'hy2' });
  const u = s.users()[0], cfg = s.nodes.render(TPL, u, s.srv, { hy2: true });
  const v = cfg[0].outbounds.find((o) => o.settings?.vnext), hy = cfg[1].outbounds.find((o) => o.protocol === 'hysteria');
  assert.equal(v.settings.vnext[0].address, EXTRA);
  assert.equal((v.streamSettings.realitySettings || v.streamSettings.tlsSettings).serverName, 'se2.example.ru');
  assert.equal(hy.streamSettings.tlsSettings.serverName, 'vpn.example.ru', 'у Hysteria2 сертификат свой: имя сервера');
  const links = s.nodes.linkList(u, s.srv);
  assert.match(links[0].url, /@203.0.113.19:443?.*&sni=se2.example.ru&/); assert.match(links[1].url, /sni=vpn.example.ru/);
  // убрали имя — снова имя сервера; убрали адрес с именем — список имён пересобран
  assert.equal((await s.api('PATCH', `/api/nodes/${id}`, { domain: '' })).code, 200); assert.deepEqual(certs.at(-1), ['', '']);
  assert.equal(s.nodes.render(TPL, u, s.srv, {})[0].outbounds.find((o) => o.settings?.vnext).streamSettings.realitySettings?.serverName ?? 'vpn.example.ru', 'vpn.example.ru');
});

// «Свой адрес» у Lave и AmneziaWG задавался отдельным полем; теперь адрес — галочка протокола в карточке адреса
test('адрес Lave из прежних настроек переезжает в серверы: строка адреса с Lave, подключения идут туда же', async () => {
  const s = setup({ laveIp: EXTRA, laveSet: true });
  s.db.prepare("INSERT INTO kit_lines (kit_id, pos, name, out, via, proto) VALUES (?, 0, 'L', 0, 0, 'lave')").run(s.kit);
  await s.nodes.bindServices();
  const a = s.nodes.state().addrs.find((x) => x.addr === EXTRA);
  assert.deepEqual(a.protos, ['lave']);
  assert.equal(lines(s)[0].out, a.id);        // люди ходят на тот же адрес, что и раньше
  assert.equal(lines(s)[0].problem, '');
  assert.deepEqual(s.sets, ['']);             // служба слушает все адреса, лишнее закрывает файрвол
  await s.nodes.bindServices(); assert.deepEqual(s.sets, ['']);   // повторный запуск ничего не меняет
});

test('Lave слушает адрес входов сервера, а отмеченный на дополнительном адресе — все адреса', async () => {
  const s = setup({ laveIp: MAIN, bind: MAIN, laveSet: true });
  await s.nodes.bindServices(); assert.deepEqual(s.sets, []);   // привязка к адресу входов остаётся как была
  const id = (await s.api('POST', '/api/nodes', { kind: 'addr', ip: EXTRA })).body.node;
  await s.api('PATCH', '/api/nodes/' + id, { protos: ['lave'] }); assert.deepEqual(s.sets, ['']);
  await s.api('PATCH', '/api/nodes/' + id, { protos: [] }); assert.deepEqual(s.sets, ['', MAIN]);
});

test('проверка адреса: точки в России спрашиваются, только когда на адресе открыт TCP 443', async () => {
  const asked = [], more = { inspect: async (ip, tcp) => { asked.push([ip, tcp]); return { state: tcp ? 'ok' : 'closed', listed: false } } };
  const s = setup({ more }), id = (await s.api('POST', '/api/nodes', { kind: 'addr', ip: EXTRA })).body.node;
  assert.equal((await s.api('POST', `/api/nodes/${id}/check`)).body.check.state, 'closed');
  await s.api('PATCH', '/api/nodes/' + id, { protos: ['xhttp'] });
  assert.equal((await s.api('POST', `/api/nodes/${id}/check`)).body.check.state, 'ok');
  assert.deepEqual(asked, [[EXTRA, false], [EXTRA, true]]);
});

test('выгрузка блокировок: адрес ищется и отдельной строкой, и в подсети', () => {
  const list = ['1.2.0.0/24', '31.59.153.0/26', '8.8.8.8'];
  assert.equal(inList('31.59.153.20', list), true);
  assert.equal(inList('31.59.153.84', list), false);
  assert.equal(inList('8.8.8.8', list), true);
  assert.equal(inList('8.8.8.9', list), false);
});
