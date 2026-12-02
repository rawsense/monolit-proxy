// Lave: сверка людей с устройством, запасы форм в папке для демона, подключение в подписке.
// Вместо настоящего устройства — сервер на сокете, который отвечает на «get=1» и «set=1» как amneziawg-go.
// Запуск: node --test --test-timeout=60000 --test-force-exit test/lave.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:net';
import { DatabaseSync } from 'node:sqlite';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { mkdtempSync, readdirSync, readFileSync } from 'node:fs';

const SOCK = process.platform === 'win32' ? `\\\\.\\pipe\\monolit-lave-test-${process.pid}` : join(tmpdir(), `monolit-lave-test-${process.pid}.sock`);
process.env.MP_LAVE_SOCK = SOCK;
const { createLave, userIp, stockStarts } = await import('../server/lave.mjs');
const { makeStock } = await import('../server/lave/factory.mjs');

// ---------- устройство-заглушка ----------
const dev = { fields: {}, peers: new Map() };
const server = createServer((c) => {
  let buf = '';
  c.setEncoding('utf8');
  c.on('data', (d) => {
    buf += d; if (!buf.endsWith('\n\n')) return;
    const lines = buf.trim().split('\n'); buf = '';
    if (lines[0] === 'get=1') {
      const out = Object.entries(dev.fields).map(([k, v]) => `${k}=${v}`);
      for (const [pub, p] of dev.peers) out.push(`public_key=${pub}`, `preshared_key=${p.psk}`, ...(p.endpoint ? [`endpoint=${p.endpoint}`] : []), `last_handshake_time_sec=${p.hs}`, `tx_bytes=${p.tx}`, `rx_bytes=${p.rx}`, ...p.allowed.map((a) => `allowed_ip=${a}`));
      return c.end(out.join('\n') + '\nerrno=0\n\n');
    }
    let p = null;
    for (const l of lines.slice(1)) {
      const i = l.indexOf('='), k = l.slice(0, i), v = l.slice(i + 1);
      if (k === 'public_key') { p = dev.peers.get(v) || { psk: '', allowed: [], rx: 0, tx: 0, hs: 0, endpoint: '' }; dev.peers.set(v, p); p.key = v }
      else if (!p) dev.fields[k] = v;
      else if (k === 'remove') dev.peers.delete(p.key);
      else if (k === 'preshared_key') p.psk = v;
      else if (k === 'replace_allowed_ips') p.allowed = [];
      else if (k === 'allowed_ip') p.allowed.push(v);
    }
    c.end('errno=0\n\n');
  });
});
await new Promise((ok) => server.listen(SOCK, ok));

// ---------- админка-заглушка ----------
const db = new DatabaseSync(':memory:');
db.exec("CREATE TABLE settings (k TEXT PRIMARY KEY, v TEXT NOT NULL); CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL)");
for (const n of ['Аня', 'Боря']) db.prepare('INSERT INTO users (name) VALUES (?)').run(n);
const users = () => db.prepare('SELECT * FROM users ORDER BY id').all();
const calls = [], dir = mkdtempSync(join(tmpdir(), 'monolit-lave-stocks-'));
const agent = async (line) => { calls.push(line); return { code: 0, out: '' } };
// фабрика настоящая, но с малым числом кандидатов: тест идёт секунды, а не полминуты
const made = [];
const quick = async (key, taken) => { made.push(taken.slice()); const s = makeStock(key, { size: 4, candidates: 10, taken }); return { v: s.v, forms: s.forms, dist: s.dist } };
let ready = 0;
const lave = createLave({ db, log: () => {}, agent, domain: () => 'vpn.example.com', outIp: () => '', onReady: () => { ready++ }, makeStock: quick, stocksDir: dir });
const wait = async (cond) => { for (let i = 0; i < 400 && !cond(); i++) await new Promise((ok) => setTimeout(ok, 25)); assert.ok(cond(), 'не дождались') };

test('адреса людей в своей сети, не в сети AmneziaWG', () => {
  assert.equal(userIp(1), '10.14.0.2');
  assert.equal(userIp(65534), '');
});

test('включение запускает контейнер и задаёт устройству обычные параметры WireGuard', async () => {
  assert.deepEqual(await lave.set({ on: true, port: 45001 }), { ok: true });
  await wait(() => lave.stateForAdmin().state === 'on');
  assert.ok(calls.includes('lave on 45001 - -'));
  await lave.sync(users());
  assert.equal(dev.fields.listen_port, '45001');
  assert.ok(dev.fields.private_key, 'ключ сервера задан');
  assert.equal(dev.fields.jc, undefined, 'добавок AmneziaWG нет: вид пакетов задаёт форма');
  assert.equal(dev.peers.size, 2);
  assert.deepEqual([...dev.peers.values()].map((p) => p.allowed[0]).sort(), ['10.14.0.2/32', '10.14.0.3/32']);
});

test('запасы форм собираются по одному, и начала пакетов у людей не совпадают', async () => {
  await wait(() => users().every((u) => u.lave_stock) || (lave.sync(users()), false));
  const [a, b] = users().map((u) => JSON.parse(u.lave_stock));
  assert.equal(a.forms.length, 4);
  const sa = stockStarts(a), sb = stockStarts(b);
  for (const x of sa) for (const y of sb) assert.ok(!x.startsWith(y) && !y.startsWith(x), 'начало пакета одного человека не должно быть началом пакета другого');
  assert.deepEqual(made[1], sa, 'второй запас собран со знанием начал первого');
  assert.ok(ready >= 2, 'после каждого запаса админка зовёт сверку');
});

test('папка для демона: файл на человека, без лишнего', async () => {
  await lave.sync(users());
  assert.deepEqual(readdirSync(dir).sort(), ['1.json', '2.json']);
  assert.deepEqual(JSON.parse(readFileSync(join(dir, '1.json'), 'utf8')), JSON.parse(users()[0].lave_stock));
  await lave.sync(users().slice(0, 1));   // второго человека убрали
  assert.deepEqual(readdirSync(dir), ['1.json']);
  assert.equal(dev.peers.size, 1);
  await lave.sync(users());
});

test('подключение в подписке несёт запас форм, а без запаса подключения нет', () => {
  const ob = lave.outbound(users()[0]);
  assert.equal(ob.protocol, 'wireguard');
  assert.equal(ob.settings.mtu, 1360);
  assert.equal(ob.settings.address[0], '10.14.0.2');
  assert.equal(ob.settings.peers[0].endpoint, 'vpn.example.com:45001');
  assert.equal(ob.settings.lave.forms.length, 4);
  assert.equal(ob.settings.awg, undefined);
  lave.dropStock(2);
  assert.equal(lave.outbound(users()[1]), null);
});

test('трафик и кто в сети считаются как у AmneziaWG', async () => {
  await lave.sync(users());
  const p = [...dev.peers.values()][0];
  p.rx = 1000; p.tx = 5000; p.hs = Math.floor(Date.now() / 1000); p.endpoint = '203.0.113.5:40000';
  const r = await lave.sync(users());
  assert.deepEqual(r.traffic[1], { up: 1000, down: 5000 });
  assert.ok(r.online[1]['203.0.113.5']);
});

test('выключение останавливает контейнер', async () => {
  assert.deepEqual(await lave.set({ on: false }), { ok: true });
  assert.ok(calls.includes('lave off'));
  assert.equal(lave.outbound(users()[0]), null);
  server.close();
});
