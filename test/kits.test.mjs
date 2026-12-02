// Наборы людей: набор хранится у человека явно, смена набора «для новых людей» не трогает тех, кто уже есть.
// Запуск: node --test --test-timeout=30000 --test-force-exit test/kits.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createExits } from '../server/exits.mjs';
import { createNodes } from '../server/nodes.mjs';
import { openDb } from '../server/db.mjs';

function setup(db) {
  const vision = { tag: 'vision-in', port: 443, listen: '0.0.0.0' };
  const xray = { detect: () => ({ vision }), addClient: async () => {}, removeClient: async () => {} };
  const exits = createExits({ db, log: () => {} });
  const users = () => db.prepare('SELECT * FROM users ORDER BY id').all();
  return createNodes({ db, xray, log: () => {}, dayOf: () => '2026-11-25', users, exits,
    server: () => ({ name: 'main', domain: 'vpn.example.com', fp: 'firefox', ports: { vision: 443 } }), awg: { ready: () => false } });
}
const addUser = (db, name, kit = 0) => db.prepare("INSERT INTO users (name, token, uuid, hy2, created_at, kit_id) VALUES (?, ?, ?, 'h', 0, ?)").run(name, 't' + name, 'u' + name, kit).lastInsertRowid;

test('люди без набора при запуске закрепляются за набором по умолчанию', () => {
  const db = openDb(':memory:'); setup(db);
  const first = db.prepare('SELECT id FROM kits').get().id;
  const a = addUser(db, 'a'), gone = addUser(db, 'b', 999);
  setup(db);   // перезапуск
  const kit = (id) => db.prepare('SELECT kit_id FROM users WHERE id = ?').get(id).kit_id;
  assert.equal(kit(a), first); assert.equal(kit(gone), first);
});

test('новый набор по умолчанию: прежние люди остаются в своём', () => {
  const db = openDb(':memory:'); const nodes = setup(db);
  const first = db.prepare('SELECT id FROM kits').get().id;
  const a = addUser(db, 'a', nodes.pickKit(0));
  const second = Number(db.prepare("INSERT INTO kits (name) VALUES ('второй')").run().lastInsertRowid);
  db.exec('UPDATE kits SET is_default = 0'); db.prepare('UPDATE kits SET is_default = 1 WHERE id = ?').run(second);
  const u = db.prepare('SELECT * FROM users WHERE id = ?').get(a);
  assert.equal(nodes.kitOf(u).id, first);
  assert.equal(nodes.pickKit(0), second); assert.equal(nodes.pickKit(first), first); assert.equal(nodes.pickKit(12345), second);
});

test('человек только на входах из своего набора: убранное из набора подключение не пускает по старой подписке', async () => {
  const { Xray } = await import('../server/xray.mjs');
  const db = openDb(':memory:'); const nodes = setup(db);
  const full = Number(db.prepare("INSERT INTO kits (name) VALUES ('основной')").run().lastInsertRowid);
  db.prepare("INSERT INTO kit_lines (kit_id, name, proto) VALUES (?, 'Основной', 'vision')").run(full);
  const awgKit = Number(db.prepare("INSERT INTO kits (name) VALUES ('amnezia')").run().lastInsertRowid);
  db.prepare("INSERT INTO kit_lines (kit_id, name, proto) VALUES (?, 'Stockholm', 'awg')").run(awgKit);
  const a = addUser(db, 'a', full), b = addUser(db, 'b', awgKit);
  const row = (id) => db.prepare('SELECT * FROM users WHERE id = ?').get(id);
  assert.deepEqual(nodes.userKinds(row(a)), ['vision']);
  assert.deepEqual(nodes.userKinds(row(b)), []);
  // выключенное подключение тоже не пускает
  db.prepare("UPDATE kit_lines SET enabled = 0 WHERE kit_id = ?").run(full);
  assert.deepEqual(nodes.userKinds(row(a)), []);
  db.prepare("UPDATE kit_lines SET enabled = 1 WHERE kit_id = ?").run(full);

  const x = new Xray({});
  x.userKinds = nodes.userKinds;
  const cfg = { inbounds: [{ tag: 'vision-in', protocol: 'vless', port: 443, streamSettings: { network: 'raw', security: 'tls' }, settings: { clients: [{ id: 'чужой', email: 'someone' }] } }] };
  const out = x.fillUsers(cfg, [row(a), row(b)], ['vision']);
  const emails = out.inbounds[0].settings.clients.map((c) => c.email).sort();
  assert.deepEqual(emails, ['mp-' + a, 'someone']);
});

test('набор: отображаемое имя и ссылка поддержки сохраняются и видны в админке, пустые — пусто', async () => {
  const db = openDb(':memory:'); const nodes = setup(db);
  const id = db.prepare('SELECT id FROM kits').get().id, out = [];
  const h = (b) => ({ readBody: async () => b, json: (res, code, o) => out.push([code, o]), state: () => nodes.state(), sync: async () => {} });
  await nodes.api({ method: 'PATCH' }, {}, `/api/kits/${id}`, h({ title: '  MonolitVPN  ', support_url: 'https://t.me/support' }));
  assert.equal(out.at(-1)[0], 200);
  let k = nodes.state().kits.find((x) => x.id === id);
  assert.equal(k.title, 'MonolitVPN'); assert.equal(k.support_url, 'https://t.me/support'); assert.equal(k.name, 'Обычный');
  assert.equal(nodes.kitOf({ kit_id: id }).title, 'MonolitVPN');
  await nodes.api({ method: 'PATCH' }, {}, `/api/kits/${id}`, h({ title: '', support_url: '' }));
  k = nodes.state().kits.find((x) => x.id === id);
  assert.equal(k.title, ''); assert.equal(k.support_url, '');
});

test('Lave в наборе: сверка знает, кому он нужен, а в подписке он только для monolit client', () => {
  const db = openDb(':memory:');
  const vision = { tag: 'vision-in', port: 443, listen: '0.0.0.0' };
  const xray = { detect: () => ({ vision }), addClient: async () => {}, removeClient: async () => {} };
  const exits = createExits({ db, log: () => {} });
  const ob = { tag: 'proxy', protocol: 'wireguard', settings: { lave: { v: 1, forms: [] } } };
  const nodes = createNodes({ db, xray, log: () => {}, dayOf: () => '2026-12-02', users: () => [], exits,
    server: () => ({ name: 'main', domain: 'vpn.example.com', fp: 'firefox', ports: { vision: 443 } }),
    awg: { ready: () => false }, lave: { ready: () => true, conf: () => ({ port: 45001 }), outbound: () => ob } });
  const kit = Number(db.prepare("INSERT INTO kits (name) VALUES ('lave')").run().lastInsertRowid);
  db.prepare("INSERT INTO kit_lines (kit_id, name, proto) VALUES (?, 'Свой', 'lave')").run(kit);
  const plain = Number(db.prepare("INSERT INTO kits (name) VALUES ('обычный')").run().lastInsertRowid);
  db.prepare("INSERT INTO kit_lines (kit_id, name, proto) VALUES (?, 'Основной', 'vision')").run(plain);
  const row = (id) => db.prepare('SELECT * FROM users WHERE id = ?').get(id);
  const a = row(addUser(db, 'a', kit)), b = row(addUser(db, 'b', plain));
  assert.equal(typeof nodes.wantsLave, 'function', 'сверке нужна функция «кому нужен Lave»');
  assert.equal(nodes.wantsLave(a), true); assert.equal(nodes.wantsLave(b), false);
  assert.equal(nodes.wantsAwg(a), false, 'Lave не должен считаться AmneziaWG');
  assert.deepEqual(nodes.userKinds(a), [], 'Lave не вход Xray');
  const parsed = { tpl: '{"remarks": "${REMARK}", "outbounds": [${PROXY_OUTBOUND}]}', outbounds: {}, version: 1 };
  const mine = nodes.render(parsed, a, { name: 'main', domain: 'vpn.example.com', ports: {} }, { lave: true });
  assert.equal(mine.length, 1); assert.equal(mine[0].outbounds[0].settings.lave.v, 1);
  assert.equal(nodes.render(parsed, a, { name: 'main', domain: 'vpn.example.com', ports: {} }, {}).length, 0, 'чужому приложению Lave не выдаётся');
});
