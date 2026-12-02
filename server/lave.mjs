// Lave рядом с Xray и AmneziaWG: отдельная служба monolit-lave (команда «lave» помощника). Это второй экземпляр Xray —
// сборка из исходников monolit client, в ней есть маска пакетов Lave — с одним входом Hysteria2. На проводе пакеты
// выглядят так, как велит форма: QUIC под ней не виден. У каждого человека свой запас форм: его делает фабрика
// (server/lave/factory.mjs), админка хранит в базе, отдаёт клиенту в подписке и кладёт файлом в папку, которую читает
// служба. Основной Xray сервера при этом не трогается. Работает только с клиентом monolit.
import { randomBytes, randomInt, X509Certificate, createHash } from 'node:crypto';
import { execFile } from 'node:child_process';
import { mkdirSync, readdirSync, readFileSync, writeFileSync, unlinkSync, existsSync, chmodSync, renameSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { getSetting, setSetting } from './db.mjs';
import { Xray, EMAIL } from './xray.mjs';

const ARCH = process.arch === 'arm64' ? 'arm64' : 'amd64';
// сборка службы лежит рядом со сборками ворот: её кладёт install.sh из выпуска (в образе /app/gate)
const BIN_SRC = process.env.MP_GATE_DIR ? join(process.env.MP_GATE_DIR, `monolit-lave-linux-${ARCH}`) : fileURLToPath(new URL(`../gate/monolit-lave-linux-${ARCH}`, import.meta.url));
const DIR = join(process.env.MP_DATA || '.', 'lave');   // папку данных видит хост: там сборка, настройки и запасы
const FACTORY = join(dirname(fileURLToPath(import.meta.url)), 'lave', 'factory.mjs');
const J = (s, d) => { try { return JSON.parse(s) } catch { return d } };
const STOCK_SIZE = 16;   // форм в запасе человека
const NAME = 'lave';     // имя в сертификате: наружу не видно (рукопожатие скрыто формой), клиент сверяет отпечаток
const TAG = 'lave';
// клиент не должен дотянуться через Lave до самого сервера и его внутренних сетей
const PRIVATE = ['127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16', '100.64.0.0/10', '::1/128', 'fc00::/7', 'fe80::/10'];

// начала пакетов от клиента у всех форм запаса: по ним сервер узнаёт форму, у разных людей они не должны совпадать
export const stockStarts = (stock) => (stock?.forms || []).map((f) => Buffer.from(f.hdr[0].u).toString('hex'));

// Фабрика считает запас около десяти секунд, поэтому идёт отдельным процессом: админка в это время отвечает как обычно
const runFactory = (key, taken) => new Promise((ok, fail) => {
  execFile(process.execPath, [FACTORY, key, String(STOCK_SIZE), '--taken', taken.join(',')], { timeout: 180_000, maxBuffer: 4 << 20 },
    (e, out) => { if (e) return fail(e); const s = J(out, null); s?.forms?.length ? ok({ v: s.v, forms: s.forms, dist: s.dist }) : fail(new Error('фабрика вернула пустой запас')) });
});
// Сертификат выпускает сама сборка службы (xray tls cert): на десять лет, без домена
const runCert = (bin) => new Promise((ok, fail) => {
  execFile(bin, ['tls', 'cert', `-domain=${NAME}`, '-expire=87600h'], { timeout: 20_000 }, (e, out) => {
    const c = J(out, null); e || !c?.certificate?.length || !c?.key?.length ? fail(new Error('сертификат Lave не выпущен: ' + (e?.message || 'пустой ответ'))) : ok({ cert: c.certificate, key: c.key });
  });
});
export const certPin = (lines) => createHash('sha256').update(new X509Certificate(lines.join('\n')).raw).digest('hex');
const same = (f, v) => { try { return Buffer.compare(readFileSync(f), Buffer.from(v)) === 0 } catch { return false } };

export function createLave({ db, log, agent, domain, outIp, onReady, makeStock = runFactory, makeCert = runCert, dir = DIR, binSrc = BIN_SRC, xrayOf = (o) => new Xray(o) }) {
  const have = new Set(db.prepare('PRAGMA table_info(users)').all().map((c) => c.name));
  if (!have.has('lave_stock')) db.exec("ALTER TABLE users ADD COLUMN lave_stock TEXT NOT NULL DEFAULT ''");
  const bin = join(dir, 'monolit-lave'), cfgFile = join(dir, 'lave.json'), stocksDir = join(dir, 'stocks');

  const conf = () => J(getSetting(db, 'lave', ''), null) || { on: false, port: 0 };
  const save = (c) => setSetting(db, 'lave', JSON.stringify(c));
  let state = 'off', error = '', busy = false;   // off | starting | on | error
  const built = () => existsSync(binSrc);
  const ready = () => { const c = conf(); return !!(c.on && c.pin) };
  const xr = (c) => xrayOf({ bin, config: cfgFile, api: `127.0.0.1:${c.api}` });

  const stockOf = (u) => J(u.lave_stock, null);
  // сборка службы на месте (нужна и без Lave на этом сервере: ею выпускается сертификат для ноды)
  function place() {
    if (!built()) throw new Error('В этой установке нет сборки Lave: обновите monolit');
    mkdirSync(dir, { recursive: true });
    const src = readFileSync(binSrc), fresh = !same(bin, src);
    if (fresh) { writeFileSync(bin + '.new', src); chmodSync(bin + '.new', 0o755); renameSync(bin + '.new', bin) }
    return fresh;
  }
  // сертификат и его отпечаток: для этого сервера и для службы Lave на ноде
  async function keys() { place(); const k = await makeCert(bin); return { cert: k.cert, key: k.key, pin: certPin(k.cert) } }
  const dropStock = (id) => db.prepare("UPDATE users SET lave_stock = '' WHERE id = ?").run(id);

  // Запасы делаются по одному: каждый новый должен знать начала пакетов всех уже выданных
  // Очередь: все, кому запас нужен, получают его подряд, а не по одному за каждое обращение
  let making = null;
  const want = new Set();
  function makeMissing(users) {
    for (const u of users) if (!stockOf(u)) want.add(u.id);
    if (making || !want.size) return;
    making = (async () => {
      for (const id of want) {
        want.delete(id);
        const u = db.prepare('SELECT * FROM users WHERE id = ?').get(id); if (!u || stockOf(u)) continue;
        const taken = db.prepare("SELECT lave_stock FROM users WHERE lave_stock != ''").all().flatMap((r) => stockStarts(J(r.lave_stock, null)));
        try { const s = await makeStock(randomBytes(16).toString('hex'), taken); db.prepare('UPDATE users SET lave_stock = ? WHERE id = ?').run(JSON.stringify(s), u.id); log('lave: запас форм готов для', u.name) }
        catch (e) { log('lave: запас форм не собран:', e.message) }
      }
    })().finally(() => { making = null; onReady?.() });
  }
  // дождаться запасов, которые сейчас собираются, но не дольше ms: нода, пришедшая за настройками, получит их сразу
  const settle = (ms) => { if (!making) return Promise.resolve(); let t; return Promise.race([making, new Promise((r) => { t = setTimeout(r, ms) })]).finally(() => clearTimeout(t)) };

  // Папка запасов для службы: файл на человека, лишние убираются. Служба сама замечает изменения
  function writeStocks(users) {
    mkdirSync(stocksDir, { recursive: true });
    const keep = new Set();
    for (const u of users) {
      const s = stockOf(u); if (!s) continue;
      const file = `${u.id}.json`, text = JSON.stringify(s); keep.add(file);
      if (!same(join(stocksDir, file), text)) writeFileSync(join(stocksDir, file), text);
    }
    for (const f of readdirSync(stocksDir)) if (f.endsWith('.json') && !keep.has(f)) { try { unlinkSync(join(stocksDir, f)) } catch {} }
  }

  const client = (u) => ({ auth: u.hy2, email: EMAIL(u.id), level: 0 });
  // Настройки службы. Папка запасов — относительно рабочей папки службы: путь у хоста и у админки в контейнере разный
  function config(c, users) {
    return { log: { loglevel: 'warning' },
      api: { tag: 'api', listen: `127.0.0.1:${c.api}`, services: ['HandlerService', 'StatsService'] }, stats: {},
      policy: { levels: { 0: { statsUserUplink: true, statsUserDownlink: true, statsUserOnline: true } } },
      inbounds: [{ tag: TAG, listen: c.ip || '0.0.0.0', port: c.port, protocol: 'hysteria', settings: { version: 2, clients: users.map(client) },
        streamSettings: { network: 'hysteria', security: 'tls', tlsSettings: { serverName: NAME, alpn: ['h3'], certificates: [{ certificate: c.cert, key: c.key }] },
          hysteriaSettings: { version: 2 }, finalmask: { quicParams: { congestion: 'bbr' }, udp: [{ type: 'lave', settings: { stocks: 'stocks' } }] } } }],
      outbounds: [{ tag: 'direct', protocol: 'freedom', ...(outIp() ? { sendThrough: outIp() } : {}) }, { tag: 'block', protocol: 'blackhole' }],
      routing: { domainStrategy: 'IPIfNonMatch', rules: [{ type: 'field', ip: PRIVATE, outboundTag: 'block' }] } };
  }
  const emailsOf = (cfg) => new Set((cfg?.inbounds?.[0]?.settings?.clients || []).map((x) => x.email));
  const withoutUsers = (cfg) => { const x = structuredClone(cfg); if (x?.inbounds?.[0]?.settings) x.inbounds[0].settings.clients = []; return JSON.stringify(x) };
  const host = (c = conf()) => c.ip || domain();

  // Сборка, сертификат и настройки на месте, служба работает. Перезапуск — только когда сменилась сборка или что-то
  // кроме списка людей: людей служба принимает на ходу. Возвращает людей, которых служба уже знает, или null
  async function ensure(c, users) {
    const newBin = place();
    const first = !c.pin;
    if (first) { c = { ...c, ...await keys() }; save(c) }
    const next = config(c, users), old = J(existsSync(cfgFile) ? readFileSync(cfgFile, 'utf8') : '', null);
    const restart = newBin || !old || withoutUsers(old) !== withoutUsers(next) || state !== 'on';
    writeFileSync(cfgFile + '.new', JSON.stringify(next, null, 1), { mode: 0o600 }); renameSync(cfgFile + '.new', cfgFile);
    if (!restart) return emailsOf(old);
    state = 'starting'; error = '';
    const r = await agent(`lave ${newBin || (old && withoutUsers(old) !== withoutUsers(next)) ? 'restart' : 'on'} ${c.port}`, 60_000);
    if (r.code !== 0) throw new Error(r.code === 2 ? 'Помощник на сервере старый: обновите monolit' : r.out.split('\n').filter(Boolean).pop() || 'Lave не запустился');
    state = 'on';
    if (first) onReady?.();   // Lave появился: людям пора выдать подключения
    return null;   // служба только что прочитала настройки: все люди уже в ней
  }

  // Сверка: служба работает, люди те, что нужны, запасы лежат в папке. Возвращает трафик и кто в сети
  async function sync(users, { full = false } = {}) {
    const c0 = conf(), none = { traffic: {}, online: {} };
    if (!c0.on || busy) return none;
    if (state === 'error' && !full) return none;
    busy = true;
    try {
      writeStocks(users); makeMissing(users);
      const known = await ensure(c0, users), x = xr(conf());
      if (known) {
        const want = new Set(users.map((u) => EMAIL(u.id)));
        try {
          for (const u of users) if (!known.has(EMAIL(u.id))) await x.addUser({ id: u.id, hy2: u.hy2 }, ['hy2']);
          for (const e of known) if (!want.has(e)) { const id = Number(/^mp-(\d+)$/.exec(e)?.[1]); if (id) await x.removeUser(id, ['hy2']) }
        } catch (e) {
          // на ходу не вышло, а в настройках на диске люди уже новые: перезапуск приведёт службу к ним
          log('lave: люди не применились на ходу, перезапуск:', e.message);
          const r = await agent(`lave restart ${conf().port}`, 60_000);
          if (r.code !== 0) throw new Error(r.out.split('\n').filter(Boolean).pop() || 'Lave не перезапустился');
          return { traffic: {}, online: {} };
        }
      }
      let traffic = {}, online = {};
      try { traffic = await x.takeTraffic(); online = await x.online() } catch (e) { if (known) throw e }   // сразу после запуска служба может ещё не отвечать
      error = '';
      return { traffic, online };
    } catch (e) { state = 'error'; error = e.message; log('lave:', e.message); return none }
    finally { busy = false }
  }

  // Выход Xray для клиента monolit: Hysteria2 с маской Lave и запасом форм человека. Сертификат клиент сверяет
  // по отпечатку. Пока запас человека не собран, подключения у него нет
  function outbound(u) {
    const c = conf();
    if (!c.on || !c.pin) return null;
    return outboundAt(u, { host: host(c), port: c.port, pin: c.pin, auth: u.hy2 });
  }
  // то же подключение к службе Lave в другом месте (нода): адрес, порт, отпечаток и ключ человека задаёт вызывающий
  function outboundAt(u, { host, port, pin, auth }) {
    const stock = stockOf(u);
    if (!stock || !host || !port || !pin) return null;
    return { tag: 'proxy', protocol: 'hysteria', settings: { address: host, port, version: 2 },
      streamSettings: { network: 'hysteria', security: 'tls', tlsSettings: { serverName: NAME, alpn: ['h3'], pinnedPeerCertSha256: pin },
        hysteriaSettings: { version: 2, auth }, finalmask: { quicParams: { congestion: 'bbr' }, udp: [{ type: 'lave', settings: { stock } }] } } };
  }
  // вход службы Lave для чужого конфига (нода): тот же вид, что у этого сервера
  const inbound = ({ port, cert, key, clients, stocks, extra = {} }) => ({ tag: TAG, listen: '0.0.0.0', port, protocol: 'hysteria', ...extra, settings: { version: 2, clients },
    streamSettings: { network: 'hysteria', security: 'tls', tlsSettings: { serverName: NAME, alpn: ['h3'], certificates: [{ certificate: cert, key }] },
      hysteriaSettings: { version: 2 }, finalmask: { quicParams: { congestion: 'bbr' }, udp: [{ type: 'lave', settings: { stocks } }] } } });

  async function set({ on, port, ip }) {
    let c = conf();
    if (ip !== undefined) {
      ip = String(ip || '').trim();
      if (ip && !/^(\d{1,3}\.){3}\d{1,3}$/.test(ip)) return { error: 'Выберите адрес из списка' };
      if (ip !== (c.ip || '')) { c = { ...c, ip }; save(c); if (c.on) { state = 'starting'; error = '' } }
      if (on === undefined) return { ok: true };
    }
    if (on) {
      if (!built()) return { error: 'В этой установке нет сборки Lave: обновите monolit' };
      const p = Number(port) || c.port || randomInt(40000, 60000);   // порт не спрашиваем: случайный, один раз
      if (!(p >= 1024 && p <= 65535)) return { error: 'Порт от 1024 до 65535' };
      if (p !== c.port || !c.on) {
        const free = await agent(`port-free ${p}`);
        if (free.code === -1) return { error: free.out };
      }
      save({ ...c, on: true, port: p, api: c.api || randomInt(20000, 39000) });
      state = 'starting'; error = '';
      return { ok: true };   // запуск — в сверке, её вызывающий ставит в очередь сразу
    }
    save({ ...c, on: false }); state = 'off'; error = '';
    const r = await agent('lave off');
    return r.code === 0 ? { ok: true } : { error: r.out || 'Не получилось остановить Lave' };
  }

  async function moved(from, to) {
    if (!from || (conf().ip || '') !== from) return false;
    return !!(await set({ ip: to || '' })).ok;
  }

  const stateForAdmin = () => { const c = conf(); return { on: !!c.on, port: c.port || 0, ip: c.ip || '', state: c.on ? state : 'off', error } };
  if (conf().on) state = 'starting';
  return { ready, sync, set, moved, outbound, outboundAt, inbound, keys, built, stockOf, needStocks: makeMissing, settle, dropStock, stateForAdmin, conf };
}
