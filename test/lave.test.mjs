// Lave: служба со своим экземпляром Xray — сборка и настройки в папке данных, люди, запасы форм, подключение в подписке.
// Вместо службы — заглушки: помощник записывает команды, «Xray» помнит, кого ему добавили и сняли.
// Запуск: node --test --test-timeout=60000 --test-force-exit test/lave.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { mkdtempSync, readdirSync, readFileSync, writeFileSync, existsSync } from 'node:fs';
import { generateKeyPairSync } from 'node:crypto';

const { createLave, stockStarts, certPin } = await import('../server/lave.mjs');
const { makeStock } = await import('../server/lave/factory.mjs');

// настоящий сертификат для отпечатка (самоподписанный, из набора тестов Node)
const CERT = `-----BEGIN CERTIFICATE-----
MIIBtjCCAVugAwIBAgITBmyf1XSXNmY/Owua2eiedgPySjAKBggqhkjOPQQDAjA5
MQswCQYDVQQGEwJVUzEPMA0GA1UEChMGQW1hem9uMRkwFwYDVQQDExBBbWF6b24g
Um9vdCBDQSAzMB4XDTE1MDUyNjAwMDAwMFoXDTQwMDUyNjAwMDAwMFowOTELMAkG
A1UEBhMCVVMxDzANBgNVBAoTBkFtYXpvbjEZMBcGA1UEAxMQQW1hem9uIFJvb3Qg
Q0EgMzBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABCmXp8ZBf8ANm+gBG1bG8lKl
ui2yEujSLtf6ycXYqm0fc4E7O5hrOXwzpcVOho6AF2hiRVd9RFgdszflZwjrZt6j
QjBAMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgGGMB0GA1UdDgQWBBSr
ttvXBp43rDCGB5Fwx5zEGbF4wDAKBggqhkjOPQQDAgNJADBGAiEA4IWSoxe3jfkr
BqWTrBqYaGFy+uGh0PsceGCmQ5nFuMQCIQCcAu/xlJyzlvnrxir4tiz+OpAUFteM
YyRIHN8wfdVoOw==
-----END CERTIFICATE-----`.split('\n');
const KEY = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ type: 'sec1', format: 'pem' }).trim().split('\n');

// ---------- заглушки ----------
const db = new DatabaseSync(':memory:');
db.exec("CREATE TABLE settings (k TEXT PRIMARY KEY, v TEXT NOT NULL); CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, hy2 TEXT NOT NULL)");
for (const n of ['Аня', 'Боря']) db.prepare('INSERT INTO users (name, hy2) VALUES (?, ?)').run(n, 'ключ-' + n);
const users = () => db.prepare('SELECT * FROM users ORDER BY id').all();
const root = mkdtempSync(join(tmpdir(), 'monolit-lave-')), dir = join(root, 'lave'), binSrc = join(root, 'monolit-lave-linux');
writeFileSync(binSrc, 'сборка 1');
const calls = [], srv = { fail: '' };
const agent = async (line) => { calls.push(line); return srv.fail && /^lave (on|restart) /.test(line) ? { code: 1, out: srv.fail } : { code: 0, out: 'ok' } };
// «Xray» службы: кто добавлен на ходу, кто снят, какой трафик отдать
const live = { added: [], removed: [], traffic: {}, online: {}, down: false, made: [] };
const xrayOf = (o) => { live.made.push(o); return {
  addUser: async (u) => { if (live.failAdd) throw new Error('служба не ответила'); live.added.push(u.id) }, removeUser: async (id) => { live.removed.push(id) },
  takeTraffic: async () => { if (live.down) throw new Error('не отвечает'); const t = live.traffic; live.traffic = {}; return t },
  online: async () => live.online } };
// фабрика настоящая, но с малым числом кандидатов: тест идёт секунды, а не полминуты
const made = [];
const quick = async (key, taken) => { made.push(taken.slice()); const s = makeStock(key, { size: 4, candidates: 10, taken }); return { v: s.v, forms: s.forms, dist: s.dist } };
let ready = 0, certs = 0, outIp = '';
const lave = createLave({ db, log: () => {}, agent, domain: () => 'vpn.example.com', outIp: () => outIp, onReady: () => { ready++ }, makeStock: quick,
  makeCert: async () => { certs++; return { cert: CERT, key: KEY } }, dir, binSrc, xrayOf });
const wait = async (cond) => { for (let i = 0; i < 400 && !cond(); i++) await new Promise((ok) => setTimeout(ok, 25)); assert.ok(cond(), 'не дождались') };
const cfg = () => JSON.parse(readFileSync(join(dir, 'lave.json'), 'utf8'));
const stocks = join(dir, 'stocks');

test('включение: сборка, сертификат и настройки в папке данных, служба запущена', async () => {
  assert.deepEqual(await lave.set({ on: true, port: 45001 }), { ok: true });
  assert.equal(lave.ready(), false, 'до первой сверки подключений не выдаём');
  await lave.sync(users());
  assert.equal(lave.stateForAdmin().state, 'on');
  assert.equal(readFileSync(join(dir, 'monolit-lave'), 'utf8'), 'сборка 1');
  assert.ok(calls.includes('lave restart 45001'));
  assert.equal(certs, 1); assert.equal(lave.ready(), true); assert.equal(ready >= 1, true, 'после запуска людям выдаются подключения');
  const c = cfg(), ib = c.inbounds[0];
  assert.equal(ib.protocol, 'hysteria'); assert.equal(ib.port, 45001); assert.equal(ib.listen, '0.0.0.0');
  assert.deepEqual(ib.streamSettings.finalmask.udp, [{ type: 'lave', settings: { stocks: 'stocks' } }]);
  assert.deepEqual(ib.settings.clients.map((x) => [x.email, x.auth]), [['mp-1', 'ключ-Аня'], ['mp-2', 'ключ-Боря']]);
  assert.deepEqual(ib.streamSettings.tlsSettings.certificates[0].certificate, CERT);
  assert.match(c.api.listen, /^127\.0\.0\.1:\d+$/);
  assert.ok(c.routing.rules[0].ip.includes('127.0.0.0/8'), 'через Lave нельзя дотянуться до самого сервера');
  assert.equal(live.made.at(-1).api, c.api.listen);
});

test('запасы форм собираются по одному, и начала пакетов у людей не совпадают', async () => {
  await wait(() => users().every((u) => u.lave_stock) || (lave.sync(users()), false));
  const [a, b] = users().map((u) => JSON.parse(u.lave_stock));
  assert.equal(a.forms.length, 4);
  const sa = stockStarts(a), sb = stockStarts(b);
  assert.ok(sa.every((x) => !sb.includes(x)), 'начала пакетов у двух людей разные');
  assert.ok(made[1].length >= 4, 'второй запас знал начала первого');
});

test('папка запасов для службы: файл на человека, без лишнего', async () => {
  await lave.sync(users());
  assert.deepEqual(readdirSync(stocks).sort(), ['1.json', '2.json']);
  assert.deepEqual(JSON.parse(readFileSync(join(stocks, '1.json'), 'utf8')), JSON.parse(users()[0].lave_stock));
});

test('людей служба принимает на ходу, без перезапуска', async () => {
  const before = calls.filter((l) => l.startsWith('lave ')).length;
  live.added = []; live.removed = [];
  await lave.sync(users().slice(0, 1));   // второго человека убрали
  assert.deepEqual(live.removed, [2]); assert.deepEqual(live.added, []);
  assert.deepEqual(readdirSync(stocks), ['1.json']);
  assert.deepEqual(cfg().inbounds[0].settings.clients.map((x) => x.email), ['mp-1'], 'настройки на диске переживут перезапуск');
  await lave.sync(users());                // и вернули
  assert.deepEqual(live.added, [2]);
  assert.equal(calls.filter((l) => l.startsWith('lave ')).length, before, 'служба не перезапускалась');
});

test('сменился адрес выхода или сборка — служба перезапускается с новыми настройками', async () => {
  outIp = '203.0.113.9'; calls.length = 0;
  await lave.sync(users());
  assert.deepEqual(calls, ['lave restart 45001']);
  assert.equal(cfg().outbounds[0].sendThrough, '203.0.113.9');
  writeFileSync(binSrc, 'сборка 2'); calls.length = 0;
  await lave.sync(users());
  assert.deepEqual(calls, ['lave restart 45001']);
  assert.equal(readFileSync(join(dir, 'monolit-lave'), 'utf8'), 'сборка 2');
  assert.equal(certs, 1, 'сертификат прежний: подписки людей остаются верными');
  calls.length = 0; await lave.sync(users());
  assert.deepEqual(calls, [], 'без изменений службу не трогаем');
});

test('подключение в подписке: Hysteria2 с маской Lave, запасом форм и отпечатком сертификата', () => {
  const ob = lave.outbound(users()[0]), ss = ob.streamSettings;
  assert.equal(ob.protocol, 'hysteria');
  assert.deepEqual(ob.settings, { address: 'vpn.example.com', port: 45001, version: 2 });
  assert.equal(ss.hysteriaSettings.auth, 'ключ-Аня');
  assert.equal(ss.tlsSettings.pinnedPeerCertSha256, certPin(CERT));
  assert.equal(ss.tlsSettings.serverName, cfg().inbounds[0].streamSettings.tlsSettings.serverName);
  assert.equal(ss.finalmask.udp[0].type, 'lave');
  assert.equal(ss.finalmask.udp[0].settings.stock.forms.length, 4);
  lave.dropStock(2);
  assert.equal(lave.outbound(users()[1]), null, 'без запаса подключения нет');
});

test('люди не применились на ходу — служба перезапускается с настройками, где они уже есть', async () => {
  live.failAdd = true; calls.length = 0;
  await lave.sync(users().slice(0, 1)); live.failAdd = false; calls.length = 0;
  live.failAdd = true;
  await lave.sync(users());
  live.failAdd = false;
  assert.deepEqual(calls, ['lave restart 45001']);
  assert.equal(lave.stateForAdmin().state, 'on');
  assert.deepEqual(cfg().inbounds[0].settings.clients.map((x) => x.email), ['mp-1', 'mp-2']);
});

test('трафик и кто в сети приходят от службы', async () => {
  live.traffic = { 1: { up: 1000, down: 5000 } }; live.online = { 1: { '203.0.113.5': 1 } };
  const r = await lave.sync(users());
  assert.deepEqual(r.traffic[1], { up: 1000, down: 5000 });
  assert.ok(r.online[1]['203.0.113.5']);
});

test('свой адрес входа: служба слушает его, подписка ведёт на него', async () => {
  assert.deepEqual(await lave.set({ ip: '198.51.100.7' }), { ok: true });
  calls.length = 0; await lave.sync(users());
  assert.deepEqual(calls, ['lave restart 45001']);
  assert.equal(cfg().inbounds[0].listen, '198.51.100.7');
  assert.equal(lave.outbound(users()[0]).settings.address, '198.51.100.7');
  assert.equal(await lave.moved('198.51.100.7', ''), true);
  await lave.sync(users());
});

test('служба не запустилась — ошибка видна в админке, следующая полная сверка пробует снова', async () => {
  srv.fail = 'listen udp 0.0.0.0:45001: bind: address already in use';
  await lave.set({ ip: '198.51.100.8' }); await lave.sync(users());
  assert.equal(lave.stateForAdmin().state, 'error');
  assert.match(lave.stateForAdmin().error, /address already in use/);
  srv.fail = ''; await lave.set({ ip: '' });
  await lave.sync(users(), { full: true });
  assert.equal(lave.stateForAdmin().state, 'on');
});

test('выключение останавливает службу, подключения из подписок пропадают', async () => {
  assert.deepEqual(await lave.set({ on: false }), { ok: true });
  assert.ok(calls.includes('lave off'));
  assert.equal(lave.outbound(users()[0]), null);
  assert.ok(existsSync(join(dir, 'lave.json')), 'настройки остаются: включение вернёт тот же сертификат');
});

test('нет сборки в установке — включение отказывает понятными словами', async () => {
  const bare = createLave({ db, log: () => {}, agent, domain: () => 'x', outIp: () => '', dir: join(root, 'none'), binSrc: join(root, 'нет-такой') });
  assert.match((await bare.set({ on: true })).error, /нет сборки Lave/);
});
