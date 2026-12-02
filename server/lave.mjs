// Lave рядом с Xray и AmneziaWG: отдельный контейнер monolit-lave (см. lave/ и команду «lave» помощника).
// Внутри тот же WireGuard, что у AmneziaWG, но на проводе пакеты выглядят так, как велит форма. У каждого человека
// свой запас форм: его делает фабрика (server/lave/factory.mjs), админка хранит в базе, отдаёт клиенту в подписке
// и кладёт файлом в папку, которую читает демон. Работает только с клиентом monolit.
import { createConnection } from 'node:net';
import { randomBytes, randomInt } from 'node:crypto';
import { execFile } from 'node:child_process';
import { mkdirSync, readdirSync, readFileSync, writeFileSync, unlinkSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { now, getSetting, setSetting } from './db.mjs';
import { newKeys, parseGet } from './awg.mjs';

const SOCK = process.env.MP_LAVE_SOCK || '/run/monolit/lave/lave0.sock';
const STOCKS = process.env.MP_LAVE_STOCKS || '/run/monolit/lave/stocks';
const FACTORY = join(dirname(fileURLToPath(import.meta.url)), 'lave', 'factory.mjs');
const J = (s, d) => { try { return JSON.parse(s) } catch { return d } };
const hex = (b) => Buffer.from(b, 'base64').toString('hex');
const ONLINE = 180;      // секунд с последнего обмена ключами — человек «в сети»
const MTU = 1360;        // потолок пакета на проводе 1420 минус шапка формы, мета и обёртка WireGuard
const STOCK_SIZE = 16;   // форм в запасе человека

// адрес человека: 10.14.0.2 — первый, 10.14.0.1 — сам сервер
export const userIp = (id) => { const n = id + 1; return n >= 2 && n <= 65534 ? `10.14.${n >> 8}.${n & 255}` : '' };
// начала пакетов от клиента у всех форм запаса: по ним сервер узнаёт форму, у разных людей они не должны совпадать
export const stockStarts = (stock) => (stock?.forms || []).map((f) => Buffer.from(f.hdr[0].u).toString('hex'));

function uapi(text, timeout = 4000) {
  return new Promise((ok, fail) => {
    let out = '', done = false;
    const fin = (e) => { if (done) return; done = true; s.destroy(); e ? fail(e) : ok(out) };
    const s = createConnection(SOCK, () => s.write(text + '\n\n'));
    s.setEncoding('utf8');
    s.on('data', (c) => { out += c; if (out.endsWith('\n\n')) fin() });
    s.on('end', () => fin());
    s.on('error', (e) => fin(new Error(e.code === 'ENOENT' || e.code === 'ECONNREFUSED' ? 'Lave не запущен' : e.message)));
    setTimeout(() => fin(new Error('Lave не ответил')), timeout);
  });
}
const errno = (out) => Number(/(?:^|\n)errno=(-?\d+)/.exec(out)?.[1] ?? -1);

// Фабрика считает запас около десяти секунд, поэтому идёт отдельным процессом: админка в это время отвечает как обычно
const runFactory = (key, taken) => new Promise((ok, fail) => {
  execFile(process.execPath, [FACTORY, key, String(STOCK_SIZE), '--taken', taken.join(',')], { timeout: 180_000, maxBuffer: 4 << 20 },
    (e, out) => { if (e) return fail(e); const s = J(out, null); s?.forms?.length ? ok({ v: s.v, forms: s.forms, dist: s.dist }) : fail(new Error('фабрика вернула пустой запас')) });
});

export function createLave({ db, log, agent, domain, outIp, onReady, makeStock = runFactory, stocksDir = STOCKS }) {
  const have = new Set(db.prepare('PRAGMA table_info(users)').all().map((c) => c.name));
  for (const col of ['awg_priv', 'awg_pub', 'awg_psk', 'lave_stock']) if (!have.has(col)) db.exec(`ALTER TABLE users ADD COLUMN ${col} TEXT NOT NULL DEFAULT ''`);

  const conf = () => J(getSetting(db, 'lave', ''), null) || { on: false, port: 0 };
  const save = (c) => setSetting(db, 'lave', JSON.stringify(c));
  let state = 'off', error = '', busy = false, started = '';   // off | starting | on | error
  const last = new Map();                                      // открытый ключ → счётчики с прошлой сверки
  const ready = () => { const c = conf(); return !!(c.on && c.priv) };

  function ensureServer(c) { if (c.priv) return c; const k = newKeys(); return { ...c, priv: k.priv, pub: k.pub } }
  // Ключи человека общие с AmneziaWG: это один и тот же человек, а устройства разные
  function ensureUser(u) {
    if (u.awg_priv && u.awg_pub) return u;
    const k = newKeys(), psk = randomBytes(32).toString('base64');
    db.prepare('UPDATE users SET awg_priv = ?, awg_pub = ?, awg_psk = ? WHERE id = ?').run(k.priv, k.pub, psk, u.id);
    return { ...u, awg_priv: k.priv, awg_pub: k.pub, awg_psk: psk };
  }
  const stockOf = (u) => J(u.lave_stock, null);
  const dropStock = (id) => db.prepare("UPDATE users SET lave_stock = '' WHERE id = ?").run(id);

  // Запасы делаются по одному: каждый новый должен знать начала пакетов всех уже выданных
  let making = null;
  function makeMissing(users) {
    if (making) return;
    const u = users.find((x) => !stockOf(x)); if (!u) return;
    const taken = db.prepare("SELECT lave_stock FROM users WHERE lave_stock != ''").all().flatMap((r) => stockStarts(J(r.lave_stock, null)));
    making = makeStock(randomBytes(16).toString('hex'), taken)
      .then((s) => { db.prepare('UPDATE users SET lave_stock = ? WHERE id = ?').run(JSON.stringify(s), u.id); log('lave: запас форм готов для', u.name) })
      .catch((e) => log('lave: запас форм не собран:', e.message))
      .finally(() => { making = null; onReady?.() });
  }

  // Папка запасов для демона: файл на человека, лишние убираются. Демон сам замечает изменения
  function writeStocks(want) {
    mkdirSync(stocksDir, { recursive: true });
    const keep = new Set();
    for (const { u } of want.values()) {
      const s = stockOf(u); if (!s) continue;
      const file = `${u.id}.json`, text = JSON.stringify(s); keep.add(file);
      let old = ''; try { old = readFileSync(join(stocksDir, file), 'utf8') } catch {}
      if (old !== text) writeFileSync(join(stocksDir, file), text);
    }
    for (const f of readdirSync(stocksDir)) if (f.endsWith('.json') && !keep.has(f)) { try { unlinkSync(join(stocksDir, f)) } catch {} }
  }

  // Устройство — обычный WireGuard без добавок AmneziaWG: вид пакетов целиком задаёт слой формы
  const deviceLines = (c) => [`private_key=${hex(c.priv)}`, `listen_port=${c.port}`];

  const key = (c) => `${c.port}|${outIp()}|${c.ip || ''}`;
  const host = (c = conf()) => c.ip || domain();
  let pending = null;
  function start(c) {
    if (pending) return pending;
    state = 'starting'; error = '';
    pending = (async () => {
      const r = await agent(`lave on ${c.port} ${outIp() || '-'} ${c.ip || '-'}`, 15 * 60_000);   // первая сборка образа — несколько минут
      if (r.code !== 0) { state = 'error'; error = r.out.split('\n').slice(-3).join(' ') || 'Lave не запустился'; log('lave:', error); return false }
      started = key(c); state = 'on'; return true;
    })().finally(() => { pending = null });
    return pending;
  }

  // Сверка: устройство настроено, люди те, что нужны, запасы лежат в папке. Возвращает трафик и кто в сети, как AmneziaWG
  async function sync(users, { full = false } = {}) {
    const c = conf(), none = { traffic: {}, online: {} };
    if (!c.on || busy) return none;
    if (state === 'error' && !full) return none;
    busy = true;
    try {
      if (state !== 'on' || (full && started !== key(c))) { if (!await start(c)) return none }
      let got;
      try { got = parseGet(await uapi('get=1')) }
      catch (e) { if (!await start(c)) return none; got = parseGet(await uapi('get=1')) }
      if (got.dev.private_key !== hex(c.priv) || Number(got.dev.listen_port) !== c.port) {
        const r = await uapi('set=1\n' + deviceLines(c).join('\n'));
        if (errno(r) !== 0) throw new Error('устройство не приняло настройки: ' + r.trim());
      }
      const want = new Map();
      for (const u0 of users) { const ip = userIp(u0.id); if (!ip) continue; const u = ensureUser(u0); want.set(hex(u.awg_pub), { u, ip }) }
      writeStocks(want); makeMissing([...want.values()].map((w) => w.u));
      const set = [];
      for (const [pub, { u, ip }] of want) {
        const p = got.peers.get(pub);
        if (!p || p.allowed.join() !== `${ip}/32`) { set.push(`public_key=${pub}`, `preshared_key=${hex(u.awg_psk)}`, 'replace_allowed_ips=true', `allowed_ip=${ip}/32`); last.set(pub, { rx: 0, tx: 0 }) }
      }
      for (const pub of got.peers.keys()) if (!want.has(pub)) { set.push(`public_key=${pub}`, 'remove=true'); last.delete(pub) }
      if (set.length) { const r = await uapi('set=1\n' + set.join('\n')); if (errno(r) !== 0) throw new Error('пользователи не применились: ' + r.trim()) }

      const t = now(), traffic = {}, online = {};
      for (const [pub, p] of got.peers) {
        const w = want.get(pub); if (!w) continue;
        const prev = last.get(pub);
        if (prev) { const up = p.rx >= prev.rx ? p.rx - prev.rx : p.rx, down = p.tx >= prev.tx ? p.tx - prev.tx : p.tx; if (up || down) traffic[w.u.id] = { up, down } }
        last.set(pub, { rx: p.rx, tx: p.tx });
        if (p.hs && t - p.hs < ONLINE && p.endpoint) online[w.u.id] = { [p.endpoint.replace(/:\d+$/, '').replace(/^\[|\]$/g, '')]: t };
      }
      error = '';
      return { traffic, online };
    } catch (e) { error = e.message; log('lave sync:', e.message); return none }
    finally { busy = false }
  }

  // Выход Xray для клиента monolit: подключение wireguard с запасом форм в settings.lave. Пока запас человека
  // не собран, подключения у него нет
  function outbound(u0) {
    const c = conf(), ip = userIp(u0.id);
    if (!c.on || !c.priv || !ip) return null;
    const u = ensureUser(u0), stock = stockOf(u); if (!stock) return null;
    return { tag: 'proxy', protocol: 'wireguard', settings: { secretKey: u.awg_priv, address: [ip], mtu: MTU, domainStrategy: 'ForceIPv4',
      peers: [{ publicKey: c.pub, preSharedKey: u.awg_psk, endpoint: `${host(c)}:${c.port}`, allowedIPs: ['0.0.0.0/0'], keepAlive: 25 }], lave: stock } };
  }

  async function set({ on, port, ip }) {
    let c = conf();
    if (ip !== undefined) {
      ip = String(ip || '').trim();
      if (ip && !/^(\d{1,3}\.){3}\d{1,3}$/.test(ip)) return { error: 'Выберите адрес из списка' };
      if (ip !== (c.ip || '')) {
        c = { ...c, ip }; save(c);
        if (c.on) { state = 'starting'; error = ''; start(c).then((ok) => { if (ok) onReady?.() }).catch((e) => { state = 'error'; error = e.message }) }
      }
      if (on === undefined) return { ok: true };
    }
    if (on) {
      const p = Number(port) || c.port || randomInt(40000, 60000);   // порт не спрашиваем: случайный, один раз
      if (!(p >= 1024 && p <= 65535)) return { error: 'Порт от 1024 до 65535' };
      if (p !== c.port || !c.on) {
        const free = await agent(`port-free ${p}`);
        if (free.code === -1) return { error: free.out };
      }
      c = ensureServer({ ...c, on: true, port: p }); save(c);
      state = 'starting'; error = '';
      start(c).then((ok) => { if (ok) onReady?.() }).catch((e) => { state = 'error'; error = e.message });
      return { ok: true };
    }
    save({ ...c, on: false }); state = 'off'; error = ''; last.clear();
    const r = await agent('lave off');
    return r.code === 0 ? { ok: true } : { error: r.out || 'Не получилось остановить Lave' };
  }

  async function moved(from, to) {
    if (!from || (conf().ip || '') !== from) return false;
    return !!(await set({ ip: to || '' })).ok;
  }

  const stateForAdmin = () => { const c = conf(); return { on: !!c.on, port: c.port || 0, ip: c.ip || '', state: c.on ? state : 'off', error } };
  if (conf().on) state = 'starting';
  return { ready, sync, set, moved, outbound, dropStock, stateForAdmin, conf };
}
