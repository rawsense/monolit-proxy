// Серверы и наборы подключений.
// Кроме нод, в списке серверов бывает «адрес» — ещё один IP этого же сервера (kind = 'addr'). Агента и Xray у него нет:
// людей на нём принимают входы самого сервера. У адреса свой список протоколов: что на нём принимается, то снаружи
// и открыто (guard.mjs, agent.sh addrs), остальное закрыто. В наборе адрес выбирается как сервер; подключение на нём —
// обычное подключение этого сервера, только клиент идёт на этот IP, а имя сайта в рукопожатии прежнее.
// Нода — второй сервер с Xray и агентом: ставится одной командой, сама раз в 30 секунд приходит сюда за конфигом
// и приносит трафик. Роли у ноды нет: чем она работает, решает подключение в наборе.
// Подключение: сервер (out, 0 — этот сервер), мост (via, 0 — без моста), протокол. Человек подключается ко входу —
// мосту, если он есть, иначе к серверу. Вход на этом сервере — Vision, XHTTP или Hysteria2; вход на ноде — Reality,
// и XHTTP внутри того же Reality; а если ноде задан домен и она выпустила сертификат — ещё Vision (порт 8443) и Hysteria2.
import { createHash, generateKeyPairSync, randomBytes, randomInt, timingSafeEqual } from 'node:crypto';
import { readFileSync, statSync } from 'node:fs';
import { networkInterfaces } from 'node:os';
import { now, token, newUuid, getSetting, userState, tx } from './db.mjs';
import { encPath, encKeys, ENC_FLOW } from './xray.mjs';
import { renderOne } from './template.mjs';

const sha = (s) => createHash('sha256').update(String(s)).digest('hex');
const same = (a, b) => { const x = Buffer.from(String(a)), y = Buffer.from(String(b)); return x.length === y.length && timingSafeEqual(x, y) };
const J = (s, d) => { try { return JSON.parse(s) } catch { return d } };
export const LINK = (id) => `mpn-${id}`;                       // клиент «нода → следующий сервер», в трафик людей не идёт
// basalt — свой протокол: XHTTP по HTTP/3 через «ворота» на UDP 443 ноды, с запасным путём по TCP (тот же XHTTP
// внутри Reality). Название для людей задаётся здесь, одной строкой, и в клиенте — одной: менять только их
export const PROTO = { vision: 'Vision', xhttp: 'XHTTP', hy2: 'Hysteria2', reality: 'Reality', awg: 'AmneziaWG', basalt: 'Basalt', lave: 'Lave' };
const LOCAL = ['vision', 'xhttp', 'hy2', 'awg', 'basalt', 'lave'];     // basalt — тоже не вход Xray: ворота перед входом XHTTP               // awg — не вход Xray: отдельный сервер AmneziaWG (awg.mjs)
const NODE_TLS = ['vision', 'hy2', 'basalt'];                           // входы ноды, которым нужен её домен и сертификат
const LAVE_API = '127.0.0.1:10087';                           // API службы Lave на ноде (у основного Xray ноды — 10085)
const NODE_443 = ['reality', 'xhttp'];                        // входы ноды на её 443 без домена
// XHTTP на ноде: Reality отдаёт ему своих клиентов, приславших не Vision, а HTTP/2 (fallbacks). Наружу — только 443
export const XH_SOCK = '/dev/shm/monolit-xh.sock';
// XHTTP с шифрованием VLESS и Vision на ноде (xray.mjs): второй вход, запросы к нему отдают ворота ноды
export const XHE_SOCK = '/dev/shm/monolit-xhe.sock';
// Вход ворот ноды по TCP: при Basalt Reality отдаёт клиентов XHTTP сначала воротам (они снимают набивку первых
// пакетов), а те — входу XHTTP. Так запасной путь Basalt защищён так же, как основной
export const GT_SOCK = '/dev/shm/monolit-gt.sock';
// Соединения XHTTP переиспользуются, как у браузера с сайтом: в Xray 26 по умолчанию одно соединение на запрос
// (maxConcurrency 1) — та же примета, по которой Vision отличали от сайтов (25–27 соединений против 3, 29.11.2026)
export const XMUX = { maxConcurrency: '16-32', hMaxRequestTimes: '600-900', hMaxReusableSecs: '1800-3000' };
// XHTTP с шифрованием для чужих приложений: соединение живёт 15–30 минут, а не до часа — долгое соединение с большим
// объёмом на один адрес само примета (07.12.2026). Смену на ходу проверил на ядрах 26.3, 26.6 и 26.10: без обрывов
export const XMUX_ENC = { ...XMUX, hMaxReusableSecs: '900-1800' };
// Набивка в заголовках XHTTP. По умолчанию у Xray 100–1000 байт: запросы выходят по 700–1300 байт, у Chrome — 370–700
// (запись его fetch 01.12.2026). Basalt шлёт 8–160, запросы получаются 420–610. Вход принимает от 8 до 1000: и новую
// набивку, и прежнюю — иначе обычный XHTTP у людей с необновлённой подпиской получил бы отказ («invalid padding»)
export const PAD_BASALT = '8-160', PAD_ACCEPT = '8-1000';
// Basalt держит одно соединение QUIC на сайт, как Chrome: до 100 потоков разом (у подключения их два), без смены
// соединения по числу запросов и по возрасту. С общим XMUX занятый телефон открывал второе соединение к тому же сайту
export const XMUX_BASALT = { maxConcurrency: '40-48' };
// у ноды Basalt шлёт отправку отдельными запросами (packet-up), потоков на подключение больше — предел ниже
export const XMUX_BASALT_NODE = { maxConcurrency: '16-32' };
const VISION_PORT = 8443;                                      // 443 на ноде занят Reality
// Агент ноды ходит на основной сервер через тот же туннель, что и люди: отдельный curl раз в 30 секунд к тому же
// адресу и порту, что и туннель, — примета (30.11.2026). Им же пользуется страница ноды (mirror.py, HTTP CONNECT):
// mixed принимает и socks агента, и CONNECT. Вход только для самой ноды, на 127.0.0.1
export const AGENT_PORT = 10086;

// Адрес ноды для подписок. Раньше им был адрес, с которого пришёл отчёт агента. С 1.11.3 агент ходит через туннель Xray,
// и отчёт приходит с адреса самого основного сервера: в подписках у Reality и XHTTP через ноду оказался адрес основного
// сервера, подключения перестали работать (30.11.2026). Теперь нода называет адрес сама (said); за NAT он частный —
// тогда годится адрес запроса, но только если он не наш собственный
const PRIVATE_V4 = /^(10\.|127\.|0\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/;
const isV4 = (s) => /^\d{1,3}(\.\d{1,3}){3}$/.test(s) && s.split('.').every((x) => Number(x) < 256);
export function nodeAddr(said, from, own) {
  said = String(said || ''); from = String(from || '').replace(/^::ffff:/, '');
  if (isV4(said) && !PRIVATE_V4.test(said)) return said;
  if (isV4(from) && !PRIVATE_V4.test(from) && !own.has(from)) return from;
  return '';
}
export function ownAddrs() {
  const out = new Set();
  for (const list of Object.values(networkInterfaces())) for (const a of list || []) out.add(a.address);
  return out;
}
// Адрес ноды оказался адресом этого сервера. Так быть не может, а если случилось (ошибка 1.11.3), подключение
// Reality или XHTTP через ноду увело бы людей напрямую на основной сервер — в обход моста, ради которого нода стоит.
// 30.11.2026 это стоило адреса: домашний провайдер заблокировал его в тот же день. Такое подключение не выдаётся
export const selfAddr = (addr, own) => !!addr && own.has(String(addr));
let ownAt = 0, ownSet = new Set();
const ownCached = () => { if (Date.now() - ownAt > 30000) { ownAt = Date.now(); ownSet = ownAddrs() } return ownSet };
const SEEN = 100;                                              // секунд без отчёта — нода «не на связи»
// Ключ человека на ноде — свой для каждого подключения: по нему нода понимает, куда его вести
export const lineUuid = (uuid, lineId) => { const h = sha(`${uuid}:${lineId}`); return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-a${h.slice(17, 20)}-${h.slice(20, 32)}` };
// Защита соединения клиента со входом Reality: k — { pub, sid } входа
export const realityStream = (serverName, fingerprint, k) => ({ network: 'raw', security: 'reality', realitySettings: { serverName, fingerprint, publicKey: k.pub, shortId: k.sid } });
// XHTTP внутри Reality: k — { pub, sid } входа, path — путь XHTTP на нём
export const xhttpStream = (serverName, fingerprint, k, path) => ({ ...realityStream(serverName, fingerprint, k), network: 'xhttp', xhttpSettings: { path: '/' + path, mode: 'auto', xmux: XMUX } });
const xhPath = () => randomBytes(9).toString('base64url').toLowerCase().replace(/[^a-z0-9]/g, '').slice(0, 10) || 'x' + Date.now().toString(36);
const cleanHost = (v) => { const d = String(v || '').trim().toLowerCase().replace(/^[a-z]+:\/\//, '').replace(/[/:?#].*$/, ''); return /^[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,}$/.test(d) && d.length <= 253 ? d : '' };

// Что видит посторонний, открывший домен ноды в браузере: обычная с виду страница входа
const PAGE = `<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex"><title>Вход</title>
<style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0b0c0e;color:#e6e7ea;font:15px/1.5 system-ui,sans-serif}form{width:min(320px,90vw);display:grid;gap:12px}h1{font-size:20px;font-weight:600;margin:0 0 4px}input,button{height:40px;border-radius:10px;border:1px solid #2a2c31;background:#141518;color:inherit;padding:0 12px;font:inherit}button{background:#e6e7ea;color:#0b0c0e;border:0;font-weight:600}p{margin:0;color:#e5484d;min-height:22px}</style></head>
<body><form onsubmit="event.preventDefault();this.querySelector('p').textContent='Неверный логин или пароль'"><h1>Вход</h1><input placeholder="Логин" autocomplete="username"><input type="password" placeholder="Пароль" autocomplete="current-password"><button>Войти</button><p></p></form></body></html>
`;

export function createNodes({ db, xray, log, dayOf, server, users, awg, lave, exits, net = () => null, cf = () => false }) {
  const WG = (k) => k === 'awg' || k === 'lave';   // не входы основного Xray: отдельные службы (AmneziaWG и Lave)
  // входы этого сервера: что нашлось в конфиге Xray, плюс AmneziaWG, если он включён
  const detect = () => ({ ...xray.detect(), ...(awg?.ready() ? { awg: { port: awg.conf().port } } : {}), ...(lave?.ready() ? { lave: { port: lave.conf().port } } : {}), ...(server().basalt ? { basalt: server().basalt } : {}) });
  db.exec(`
    CREATE TABLE IF NOT EXISTS nodes (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      addr TEXT NOT NULL DEFAULT '',        -- IP, с которого нода пришла; по нему к ней подключаются
      join_hash TEXT NOT NULL DEFAULT '',   -- одноразовый ключ из команды установки
      key_hash TEXT NOT NULL DEFAULT '',    -- постоянный ключ агента; пусто — нода ещё не подключалась
      mask TEXT NOT NULL DEFAULT 'ya.ru',   -- под какой сайт маскируется вход Reality
      priv TEXT NOT NULL, pub TEXT NOT NULL, sid TEXT NOT NULL,
      link_uuid TEXT NOT NULL,              -- с этим ключом нода ходит на следующий сервер
      info TEXT NOT NULL DEFAULT '{}',      -- последний отчёт: версия Xray, нагрузка, ошибка
      seen_at INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS kits (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, is_default INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS kit_lines (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      kit_id INTEGER NOT NULL, pos INTEGER NOT NULL DEFAULT 0,
      name TEXT NOT NULL,
      out INTEGER NOT NULL DEFAULT 0, via INTEGER NOT NULL DEFAULT 0,
      proto TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1
    );
    CREATE TABLE IF NOT EXISTS node_daily (node_id INTEGER NOT NULL, day TEXT NOT NULL, bytes INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (node_id, day));
  `);
  if (!db.prepare('PRAGMA table_info(nodes)').all().some((c) => c.name === 'domain')) db.exec("ALTER TABLE nodes ADD COLUMN domain TEXT NOT NULL DEFAULT ''");
  if (!db.prepare('PRAGMA table_info(nodes)').all().some((c) => c.name === 'ru_direct')) db.exec('ALTER TABLE nodes ADD COLUMN ru_direct INTEGER NOT NULL DEFAULT 0');
  if (!db.prepare('PRAGMA table_info(nodes)').all().some((c) => c.name === 'xhttp_path')) db.exec("ALTER TABLE nodes ADD COLUMN xhttp_path TEXT NOT NULL DEFAULT ''");
  // что слушает UDP 443 ноды: 'hy2' — вход Hysteria2 в Xray, 'basalt' — ворота. Порт один, протокол на нём тоже один
  // Lave на ноде: порт, сертификат и его отпечаток (JSON); пусто — на этой ноде Lave ещё не понадобился
  if (!db.prepare('PRAGMA table_info(nodes)').all().some((c) => c.name === 'lave')) db.exec("ALTER TABLE nodes ADD COLUMN lave TEXT NOT NULL DEFAULT ''");
  if (!db.prepare('PRAGMA table_info(nodes)').all().some((c) => c.name === 'udp')) db.exec("ALTER TABLE nodes ADD COLUMN udp TEXT NOT NULL DEFAULT 'hy2'");
  // адрес этого сервера в списке серверов: kind 'addr', protos — что на нём принимается, open — вход по UDP открыт всем
  if (!db.prepare('PRAGMA table_info(nodes)').all().some((c) => c.name === 'kind')) db.exec("ALTER TABLE nodes ADD COLUMN kind TEXT NOT NULL DEFAULT ''");
  if (!db.prepare('PRAGMA table_info(nodes)').all().some((c) => c.name === 'protos')) db.exec("ALTER TABLE nodes ADD COLUMN protos TEXT NOT NULL DEFAULT '[]'");
  if (!db.prepare('PRAGMA table_info(nodes)').all().some((c) => c.name === 'open')) db.exec('ALTER TABLE nodes ADD COLUMN open INTEGER NOT NULL DEFAULT 0');
  for (const r of db.prepare("SELECT id FROM nodes WHERE xhttp_path = '' AND kind = ''").all()) db.prepare('UPDATE nodes SET xhttp_path = ? WHERE id = ?').run(xhPath(), r.id);
  // как подписка называется в приложениях и куда ведёт кнопка «Поддержка»: пусто — имя сервера и общая ссылка
  if (!db.prepare('PRAGMA table_info(kits)').all().some((c) => c.name === 'title')) db.exec("ALTER TABLE kits ADD COLUMN title TEXT NOT NULL DEFAULT ''");
  if (!db.prepare('PRAGMA table_info(kits)').all().some((c) => c.name === 'support_url')) db.exec("ALTER TABLE kits ADD COLUMN support_url TEXT NOT NULL DEFAULT ''");
  // через какой сервер раздаётся ссылка на подписку набора: '' — сам (нода со страницей, если есть), '0' — этот сервер, иначе id ноды
  if (!db.prepare('PRAGMA table_info(kits)').all().some((c) => c.name === 'sub_via')) db.exec("ALTER TABLE kits ADD COLUMN sub_via TEXT NOT NULL DEFAULT ''");
  if (!db.prepare('PRAGMA table_info(users)').all().some((c) => c.name === 'kit_id')) db.exec('ALTER TABLE users ADD COLUMN kit_id INTEGER NOT NULL DEFAULT 0');
  // Первая версия с наборами: что раньше включалось галочками «Протоколы в подписке», становится набором «Обычный» с теми же названиями
  if (!db.prepare('SELECT 1 FROM kits').get()) {
    const id = db.prepare("INSERT INTO kits (name, is_default) VALUES ('Обычный', 1)").run().lastInsertRowid;
    const on = getSetting(db, 'kinds', 'vision,hy2').split(','), name = getSetting(db, 'server_name', 'monolit');
    LOCAL.filter((k) => on.includes(k)).sort((a, b) => on.indexOf(a) - on.indexOf(b))
      .forEach((k, i) => db.prepare('INSERT INTO kit_lines (kit_id, pos, name, proto) VALUES (?, ?, ?, ?)').run(id, i, `${name} ${PROTO[k]}`, k));
  }

  const online = new Map();   // id ноды → { at, ips: { id человека: { ip: время } } }
  const all = () => db.prepare("SELECT * FROM nodes WHERE kind = '' ORDER BY id").all();       // ноды
  const addrs = () => db.prepare("SELECT * FROM nodes WHERE kind = 'addr' ORDER BY id").all();   // адреса этого сервера
  const isAddr = (n) => n?.kind === 'addr';
  const addrProtos = (a) => [].concat(J(a?.protos, [])).filter((p) => LOCAL.includes(p));
  const boundIp = (svc) => { try { return svc?.conf().ip || '' } catch { return '' } };   // свой адрес службы (Lave, AmneziaWG)
  // адрес есть на сервере (пока адреса сервера неизвестны — считаем, что есть) и протокол на нём принимается
  const addrLive = (a) => { const ips = net()?.ips; return !ips?.length || ips.includes(a.addr) };
  const addrServes = (a, p) => addrProtos(a).includes(p) && (p !== 'lave' || !boundIp(lave) || boundIp(lave) === a.addr) && (p !== 'awg' || !boundIp(awg) || boundIp(awg) === a.addr);
  const byId = (id) => db.prepare('SELECT * FROM nodes WHERE id = ?').get(Number(id) || 0);
  const joined = (n) => !!(n && n.key_hash && n.addr);
  const tls = (n) => !!n?.domain && J(n.info, {}).cert === n.domain;   // домен задан, и нода сообщила, что сертификат на него есть
  const sni = (n) => tls(n) ? n.domain : n.mask;                       // с доменом Reality маскируется под собственный сайт ноды
  const kits = () => db.prepare('SELECT * FROM kits ORDER BY is_default DESC, id').all();
  const defKit = () => db.prepare('SELECT * FROM kits ORDER BY is_default DESC, id LIMIT 1').get();
  const kitOf = (u) => (u.kit_id && db.prepare('SELECT * FROM kits WHERE id = ?').get(u.kit_id)) || defKit();
  // набор человека хранится явно: смена набора «для новых людей» не трогает тех, кто уже есть
  const pickKit = (v) => (Number(v) && db.prepare('SELECT id FROM kits WHERE id = ?').get(Number(v))?.id) || defKit().id;
  db.prepare('UPDATE users SET kit_id = ? WHERE kit_id NOT IN (SELECT id FROM kits)').run(defKit().id);
  const linesOf = (kitId) => db.prepare('SELECT * FROM kit_lines WHERE kit_id = ? ORDER BY pos, id').all(kitId);
  const linesOn = () => db.prepare('SELECT * FROM kit_lines WHERE enabled = 1').all();
  // адрес этого сервера, на который ведёт подключение; такое подключение — вход этого сервера (entry = 0)
  const addrOf = (l) => { const n = !l.via && l.out ? byId(l.out) : null; return isAddr(n) ? n : null };
  const entry = (l) => addrOf(l) ? 0 : l.via || l.out;

  // Работает ли подключение сейчас: вход есть и подключён, следующий сервер тоже
  // Lave на ноде — отдельная служба, как на этом сервере: домен ей не нужен, идут к ней по адресу ноды.
  // laveSet — у ноды есть порт и сертификат, службе можно отдавать настройки; работает она или нет, говорит отчёт ноды
  const nodeLave = (n) => { const k = J(n?.lave, null); return k?.pin && k?.port ? k : null };
  const laveSet = (l, d = detect()) => { const e = entry(l), en = e && byId(e); return !!en && l.proto === 'lave' && joined(en) && !!nodeLave(en) && !selfAddr(en.addr, ownCached()) && (!l.via || (l.out ? joined(byId(l.out)) : !!d.vision)) };
  function usable(l, d = detect()) {
    const e = entry(l);
    if (!e) { const a = addrOf(l); return LOCAL.includes(l.proto) && !!d[l.proto] && (!a || (addrLive(a) && addrServes(a, l.proto))) }
    const en = byId(e); if (!joined(en)) return false;
    if (l.proto === 'lave') return laveSet(l, d) && !!J(en.info, {}).lave;
    if (l.proto === 'hy2' && en.udp === 'basalt') return false;
    if (l.proto === 'basalt' && !(en.udp === 'basalt' && J(en.info, {}).gate)) return false;   // ворота должны уже работать
    if (!NODE_443.includes(l.proto) && !(NODE_TLS.includes(l.proto) && tls(en))) return false;
    if (NODE_443.includes(l.proto) && selfAddr(en.addr, ownCached())) return false;   // к этим входам идут по адресу ноды
    return !l.via || (l.out ? joined(byId(l.out)) : !!d.vision);
  }
  const whyNot = (l, d) => {
    if (usable(l, d)) return '';
    const e = entry(l);
    if (!e) {
      const a = addrOf(l);
      if (a && d[l.proto]) return !addrLive(a) ? 'Этого адреса больше нет на сервере' : !addrProtos(a).includes(l.proto) ? `На адресе «${a.name}» ${PROTO[l.proto]} выключен` : `${PROTO[l.proto]} привязан к другому адресу сервера`;
      return 'На этом сервере выключен такой вход';
    }
    if (!joined(byId(e))) return 'Нода ещё не подключилась';
    if (l.proto === 'lave') {
      const en = byId(e), i = J(en.info, {});
      if (!laveReady()) return 'В этой установке нет сборки Lave: обновите сервер до свежего релиза';
      if (selfAddr(en.addr, ownCached())) return 'Адрес ноды совпал с адресом этого сервера';
      if (i.xray && !(i.v >= 6)) return 'На ноде старый агент: он обновится сам за минуту';
      if (!laveSet(l, d)) return l.via ? 'Сервер, на который ведёт мост, недоступен' : `${PROTO.lave} на ноде ещё настраивается`;
      return `${PROTO.lave} на ноде запускается, это до минуты`;
    }
    if (l.proto === 'hy2' && byId(e).udp === 'basalt') return `На UDP 443 этой ноды включён ${PROTO.basalt}`;
    if (l.proto === 'basalt' && byId(e).udp !== 'basalt') return `На UDP 443 этой ноды включён ${PROTO.hy2}`;
    if (l.proto === 'basalt' && tls(byId(e)) && !J(byId(e).info, {}).gate) return gateReady() ? 'Ворота на ноде ещё не запустились' : 'В этой установке нет ворот: обновите сервер до свежего релиза';
    if (NODE_443.includes(l.proto) && selfAddr(byId(e).addr, ownCached())) return 'Адрес ноды совпал с адресом этого сервера';
    if (!NODE_443.includes(l.proto) && !tls(byId(e))) return !byId(e).domain ? 'У ноды не задан домен' : (J(byId(e).info, {}).xray && !(J(byId(e).info, {}).v >= 2)) ? 'На ноде старый агент: запустите на ней команду для переустановки' : 'Нода ещё не выпустила сертификат';
    return 'Сервер, на который ведёт мост, недоступен';
  };

  // Какие входы этого сервера нужны людям: только те, что есть в наборах
  // Входы этого сервера, на которые пускать человека: только те, что есть в его наборе.
  // Иначе подключение, убранное из набора, продолжало работать у того, кто не обновил подписку (29.11.2026)
  const userKinds = (u) => { const want = new Set(linesOf(kitOf(u).id).filter((l) => l.enabled && !entry(l)).map((l) => l.proto === 'basalt' ? 'xhttp' : l.proto)); return LOCAL.filter((k) => !WG(k) && k !== 'basalt' && want.has(k)) };
  const kindsOn = (d = xray.detect()) => { const want = new Set(linesOn().filter((l) => !entry(l)).map((l) => l.proto === 'basalt' ? 'xhttp' : l.proto)); return LOCAL.filter((k) => !WG(k) && k !== 'basalt' && want.has(k) && d[k]) };
  // Клиенты нод на входе Vision этого сервера: через них идут люди, пришедшие по мосту
  // Нода ходит дальше своим ключом, а для людей с выходом — ключом на этот выход: так сервер знает, в какой прокси их вести
  const linkUser = (n, k) => k ? { id: lineUuid(n.link_uuid, k), email: `${LINK(n.id)}-${k}` } : { id: n.link_uuid, email: LINK(n.id) };
  // Какие ключи выхода нужны ноде via на пути к серверу out (0 — этот сервер)
  function linkKeys(via, out) {
    const t = now(), ks = new Set(), kitsOn = new Map();
    for (const l of linesOn()) if (l.via === via && l.out === out) kitsOn.set(l.kit_id, (kitsOn.get(l.kit_id) || []).concat(l));
    if (!kitsOn.size) return [];
    for (const u of users()) if (userState(u, t) === 'active') for (const l of kitsOn.get(kitOf(u).id) || []) { const k = exits.key(exits.eff(u, l)); if (k) ks.add(k) }
    return [...ks];
  }
  const linkClients = () => all().filter(joined).flatMap((n) => ['', ...linkKeys(n.id, 0)].map((k) => ({ ...linkUser(n, k), flow: 'xtls-rprx-vision', level: 0 })));
  // У подключения этого сервера с выходом — свой ключ человека на выход: иначе два подключения одного входа
  // (Vision без выхода и Vision с выходом) неотличимы, и правило выхода забрало бы оба
  const keyed = (u, k) => ({ id: u.id, uuid: lineUuid(u.uuid, k), hy2: lineUuid(u.hy2, k), email: `mp-${u.id}-${k}` });
  const lineUser = (u, l) => { const k = !entry(l) && exits.key(exits.eff(u, l)); return k ? { ...u, ...keyed(u, k) } : u };
  // Ключи выходов, которые нужны человеку на входах этого сервера
  const userKeys = (u) => [...new Set(forUser(u).filter((l) => !entry(l) && !WG(l.proto)).map((l) => exits.key(exits.eff(u, l))).filter(Boolean))].map((k) => keyed(u, k));
  // Выходы на этом сервере: люди на его входах и люди, пришедшие по мосту
  function exitGroups(d = xray.detect()) {
    const t = now(), g = new Map(), add = (users, inboundTag, e) => { const k = exits.key(e) + '|' + (inboundTag || ''); (g.get(k) || g.set(k, { users: [], inboundTag, exit: e }).get(k)).users.push(...users) };
    const lines = linesOn().filter((l) => usable(l)), byKit = new Map();
    for (const l of lines) byKit.set(l.kit_id, (byKit.get(l.kit_id) || []).concat(l));
    for (const u of users()) {
      if (userState(u, t) !== 'active') continue;
      const seen = new Set();
      for (const l of byKit.get(kitOf(u).id) || []) {
        const e = exits.eff(u, l), k = exits.key(e); if (!e || entry(l) || !d[l.proto] || seen.has(k)) continue;
        seen.add(k); add([`mp-${u.id}-${k}`], '', e);
      }
    }
    for (const n of all().filter(joined)) for (const k of linkKeys(n.id, 0)) { const x = exits.byId(k.slice(1, -1)); if (x) add([linkUser(n, k).email], '', { id: x.id, fail: k.endsWith('b') ? 'block' : 'direct', udp: x.udp !== 0 }) }
    return [...g.values()];
  }
  async function ensureLinks() {
    const xh = !!xray.detect().linkXh;
    for (const c of linkClients()) { await xray.addClient('vision', c).catch(() => {}); if (xh) { const { flow, ...x } = c; await xray.addClient('linkXh', x).catch(() => {}) } }
  }

  // ---------- подписка ----------
  function forUser(u) { const d = detect(); return linesOf(kitOf(u).id).filter((l) => l.enabled && usable(l, d)) }
  // Кому из людей нужен пользователь на сервере AmneziaWG: у кого в наборе есть такое подключение
  const wantsAwg = (u) => forUser(u).some((l) => !entry(l) && l.proto === 'awg');
  const wantsLave = (u) => forUser(u).some((l) => !entry(l) && l.proto === 'lave');
  // opts.awg — клиент понимает AmneziaWG внутри JSON (monolit client); остальным такой конфиг не отдаём: он бы у них не заработал.
  // opts.hy2 — то же для Hysteria2, но причина другая: monolit client начинает соединение QUIC как Chrome, остальные —
  // как библиотека quic-go. Чужой клиент на том же порту выдаёт сервер, поэтому Hysteria2 получает только свой
  // Подключение на адресе сервера: клиент идёт на этот IP, имя сайта в рукопожатии остаётся доменом сервера.
  // Basalt на адресе — это и QUIC, и запасной путь по TCP: оба ведут на этот адрес.
  // У адреса бывает своё имя сайта (domain): тогда входы, где имя проверяет nginx или Reality (Vision, XHTTP, Basalt),
  // идут с ним. Hysteria2 и Lave остаются с именем сервера: сертификат у них свой
  function readdress(cfg, a, srv) {
    const fix = (ob) => {
      const v = ob.settings?.vnext?.[0]; if (v) v.address = a.addr;
      if (ob.protocol === 'hysteria' && ob.settings?.address) ob.settings.address = a.addr;
      for (const p of ob.settings?.peers || []) if (p.endpoint) p.endpoint = `${a.addr}:${String(p.endpoint).split(':').pop()}`;
      const t = ob.streamSettings?.tlsSettings; if (t && !t.serverName) t.serverName = srv.domain;
      if (a.domain && ob.protocol === 'vless') for (const x of [t, ob.streamSettings?.realitySettings]) if (x && x.serverName === srv.domain) x.serverName = a.domain;
    };
    for (const ob of cfg.outbounds || []) if (ob.settings?.vnext || ob.settings?.peers || (ob.protocol === 'hysteria' && ob.settings?.address)) fix(ob);
    if (cfg.basalt?.tcp) fix(cfg.basalt.tcp);
  }
  function render(parsed, u, srv, opts = {}) {
    const out = [];
    for (const l of forUser(u)) { const from = out.length, ad = addrOf(l); try {
      const e = entry(l), n = e && byId(e);
      if (l.proto === 'hy2' && !opts.hy2) continue;
      if (l.proto === 'basalt') {
        // только monolit client: он начинает HTTP/3 как Chrome и умеет сам уйти на запасной путь
        if (!opts.basalt || !parsed.outbounds.vision) continue;
        if (!e) {
          // на этом сервере: ворота на месте Hysteria2 ведут во вход XHTTP, ключ человека — как у его XHTTP. Запасной путь —
          // тот же вход XHTTP по TCP (через nginx), как у ноды её вход внутри Reality: основной сервер и нода устроены
          // одинаково, а что через что пускать, решает хозяин наборами (01.12.2026)
          if (!srv.basalt || !srv.xhttpPath) continue;
          const mainTcp = parsed.outbounds.xhttp ? renderOne(parsed, 'xhttp', { user: lineUser(u, l), server: srv }, { remark: l.name }).outbounds.find((o) => o.settings?.vnext) : null;
          // запасной путь — тоже одно соединение на сайт: когда экран гаснет, все соединения телефона разом переезжают
          // на TCP, и с общим пределом их выходило два-три к одному адресу (аудит 04.12.2026: 450 соединений TCP за 9 часов)
          if (mainTcp?.streamSettings?.xhttpSettings) mainTcp.streamSettings.xhttpSettings.xmux = XMUX_BASALT;
          out.push(Object.assign(renderOne(parsed, 'vision', { user: lineUser(u, l), server: srv }, { remark: l.name, outbound: (ob) => {
            const v = ob.settings.vnext[0]; v.address = srv.domain; v.port = srv.basalt.port; delete v.users[0].flow;
            ob.streamSettings = { network: 'xhttp', security: 'tls', tlsSettings: { serverName: srv.domain, alpn: ['h3'], fingerprint: 'chrome' }, xhttpSettings: { path: '/' + srv.xhttpPath, mode: 'stream-up', xmux: XMUX_BASALT, xPaddingBytes: PAD_BASALT } };
          } }), { basalt: { ...(mainTcp ? { tcp: mainTcp } : {}), pad: mainTcp ? srv.basalt.pad || 1 : 1 } }));   // пометка для клиента: это Basalt, а не обычный XHTTP
          continue;
        }
        const uid = lineUuid(u.uuid, l.id), fp = srv.fp || 'firefox';
        const cfg = renderOne(parsed, 'vision', { user: lineUser(u, l), server: srv }, { remark: l.name, outbound: (ob) => {
          const v = ob.settings.vnext[0]; v.address = n.domain; v.port = 443; v.users[0].id = uid; delete v.users[0].flow;
          ob.streamSettings = { network: 'xhttp', security: 'tls', tlsSettings: { serverName: n.domain, alpn: ['h3'], fingerprint: 'chrome' }, xhttpSettings: { path: '/' + n.xhttp_path, mode: 'auto', xmux: XMUX_BASALT_NODE, xPaddingBytes: PAD_BASALT } };   // одно соединение QUIC на много запросов, как у браузера с сайтом: без xmux Xray открывал новое на каждое соединение приложения (запись с моста 01.12.2026: 20 рукопожатий за 30 с)
        } });
        // запасной путь, когда UDP душат: тот же вход XHTTP ноды, но по TCP внутри Reality. Ключ человека тот же
        if (!selfAddr(n.addr, ownCached())) {
          const tcp = structuredClone(cfg.outbounds.find((o) => o.settings?.vnext));
          tcp.settings.vnext[0].address = n.addr; tcp.streamSettings = xhttpStream(sni(n), fp, n, n.xhttp_path);
          tcp.streamSettings.xhttpSettings.xmux = XMUX_BASALT;   // одно соединение TCP на сайт, как у основного пути
          cfg.basalt = { tcp };
        }
        // набивка первых пакетов: клиенту говорим о ней, когда ворота ноды свежие — тогда и первый запрос идёт с ней
        if (J(n.info, {}).gcap >= 2) cfg.basalt = { ...cfg.basalt, pad: gateTcp(n) && cfg.basalt?.tcp ? 2 : 1 };
        out.push(cfg); continue;
      }
      if (!e && l.proto === 'awg') { const ob = opts.awg && awg.outbound(u); if (ob) out.push(renderOne(parsed, 'awg', { user: u, server: srv }, { remark: l.name, ob })); continue }
      // Lave понимает только monolit client; пока запас форм человека не собран, подключения нет
      if (e && l.proto === 'lave') {
        const k = nodeLave(n), ob = opts.lave && k && lave.outboundAt(u, { host: n.addr, port: k.port, pin: k.pin, auth: lineUuid(u.hy2, l.id) });
        if (ob) out.push(renderOne(parsed, 'lave', { user: u, server: srv }, { remark: l.name, ob })); continue;
      }
      if (!e && l.proto === 'lave') { const ob = opts.lave && lave.outbound(u); if (ob) out.push(renderOne(parsed, 'lave', { user: u, server: srv }, { remark: l.name, ob })); continue }
      const kind = !e ? l.proto : l.proto === 'hy2' ? 'hy2' : 'vision';
      if (!parsed.outbounds[kind]) continue;
      // основной вход этого сервера в режиме Reality: тот же ключ человека, другая защита соединения
      const mainReality = !e && l.proto === 'vision' && srv.reality ? (ob) => { ob.streamSettings = realityStream(srv.domain, srv.fp || 'firefox', srv.reality) } : null;
      // XHTTP этого сервера для чужого приложения: вход с шифрованием VLESS и Vision, если он есть
      const mainEnc = !e && l.proto === 'xhttp' && opts.enc && srv.xhEnc ? (ob) => {
        const x = ob.streamSettings?.xhttpSettings, us = ob.settings?.vnext?.[0]?.users?.[0]; if (!x || !us) return;
        x.path = '/' + srv.xhEnc.path; x.xmux = XMUX_ENC; us.encryption = srv.xhEnc.enc; us.flow = ENC_FLOW;
      } : null;
      out.push(renderOne(parsed, kind, { user: lineUser(u, l), server: srv }, { remark: l.name, outbound: !e ? mainReality || mainEnc : (ob) => {
        if (l.proto === 'hy2') {
          Object.assign(ob.settings, { address: n.domain, port: 443 });
          ob.streamSettings.tlsSettings.serverName = n.domain; ob.streamSettings.hysteriaSettings.auth = lineUuid(u.hy2, l.id);
          return;
        }
        const v = ob.settings.vnext[0]; v.users[0].id = lineUuid(u.uuid, l.id);
        if (l.proto === 'xhttp') {
          v.address = n.addr; v.port = 443; delete v.users[0].flow; ob.streamSettings = xhttpStream(sni(n), srv.fp || 'firefox', n, n.xhttp_path);
          if (opts.enc && nodeEnc(n)) { Object.assign(ob.streamSettings.xhttpSettings, { path: '/' + encPath(n.xhttp_path), mode: 'stream-up', xmux: XMUX_ENC }); v.users[0].encryption = encKeys(db).enc; v.users[0].flow = ENC_FLOW }
          return;
        }
        if (l.proto === 'vision') { v.address = n.domain; v.port = VISION_PORT; ob.streamSettings.tlsSettings.serverName = n.domain; return }
        v.address = n.addr; v.port = 443;
        ob.streamSettings = realityStream(sni(n), srv.fp || 'firefox', n);
      } }));
    } finally { if (ad) for (let i = from; i < out.length; i++) readdress(out[i], ad, srv) } }
    return out;
  }
  // own — подключение только для monolit client (AmneziaWG, Hysteria2): в админке ссылка видна, в подписку ссылками не идёт
  function linkList(u, srv) {
    const fp = srv.fp || 'firefox', d = srv.domain, out = [], push = (l, url) => out.push({ name: l.name, proto: !entry(l) && l.proto === 'vision' && srv.reality ? PROTO.reality : PROTO[l.proto], url, ...(l.proto === 'hy2' ? { own: true } : {}) });
    for (const l of forUser(u)) { const from = out.length, ad = addrOf(l); try {
      const e = entry(l), n = e && byId(e), name = encodeURIComponent(l.name), lu = lineUser(u, l);
      // AmneziaWG: ссылка vpn:// для приложения AmneziaVPN. В общий список ссылок подписки она не идёт: другие приложения её не понимают
      if (!e && l.proto === 'awg') { const url = awg.vpnLink(u, l.name, ad?.addr || ''); if (url) out.push({ name: l.name, proto: PROTO.awg, url, own: true }); continue }
      if (l.proto === 'basalt' || l.proto === 'lave') continue;   // ссылкой не выражается: два пути под одним подключением
      if (e && l.proto === 'hy2') push(l, `hysteria2://${encodeURIComponent(lineUuid(u.hy2, l.id))}@${n.domain}:443?sni=${n.domain}&alpn=h3#${name}`);
      else if (e && l.proto === 'vision') push(l, `vless://${lineUuid(u.uuid, l.id)}@${n.domain}:${VISION_PORT}?encryption=none&security=tls&type=tcp&flow=xtls-rprx-vision&sni=${n.domain}&fp=${fp}#${name}`);
      else if (e && l.proto === 'xhttp' && nodeEnc(n)) push(l, `vless://${lineUuid(u.uuid, l.id)}@${n.addr}:443?encryption=${encKeys(db).enc}&flow=${ENC_FLOW}&security=reality&type=xhttp&mode=stream-up&path=%2F${encPath(n.xhttp_path)}&extra=${encodeURIComponent(JSON.stringify({ xmux: XMUX_ENC }))}&sni=${sni(n)}&fp=${fp}&pbk=${n.pub}&sid=${n.sid}#${name}`);
      else if (e && l.proto === 'xhttp') push(l, `vless://${lineUuid(u.uuid, l.id)}@${n.addr}:443?encryption=none&security=reality&type=xhttp&mode=auto&path=%2F${n.xhttp_path}&extra=${encodeURIComponent(JSON.stringify({ xmux: XMUX }))}&sni=${sni(n)}&fp=${fp}&pbk=${n.pub}&sid=${n.sid}#${name}`);
      else if (e) push(l, `vless://${lineUuid(u.uuid, l.id)}@${n.addr}:443?encryption=none&security=reality&type=tcp&flow=xtls-rprx-vision&sni=${sni(n)}&fp=${fp}&pbk=${n.pub}&sid=${n.sid}#${name}`);
      else if (l.proto === 'vision' && srv.reality) push(l, `vless://${lu.uuid}@${d}:${srv.ports.vision}?encryption=none&security=reality&type=tcp&flow=xtls-rprx-vision&sni=${d}&fp=${fp}&pbk=${srv.reality.pub}&sid=${srv.reality.sid}#${name}`);
      else if (l.proto === 'vision') push(l, `vless://${lu.uuid}@${d}:${srv.ports.vision}?encryption=none&security=tls&type=tcp&flow=xtls-rprx-vision&sni=${d}&fp=${fp}#${name}`);
      else if (l.proto === 'xhttp' && srv.xhEnc) push(l, `vless://${lu.uuid}@${d}:443?encryption=${srv.xhEnc.enc}&flow=${ENC_FLOW}&security=tls&type=xhttp&mode=stream-up&path=%2F${encodeURIComponent(srv.xhEnc.path)}&extra=${encodeURIComponent(JSON.stringify({ xmux: XMUX_ENC }))}&sni=${d}&fp=${fp}&alpn=h2#${name}`);
      else if (l.proto === 'xhttp' && srv.xhttpPath) push(l, `vless://${lu.uuid}@${d}:443?encryption=none&security=tls&type=xhttp&mode=stream-up&path=%2F${encodeURIComponent(srv.xhttpPath)}&sni=${d}&fp=${fp}&alpn=h2#${name}`);
      else if (l.proto === 'hy2') push(l, `hysteria2://${encodeURIComponent(lu.hy2)}@${d}:${srv.ports.hy2}?sni=${d}&alpn=h3#${name}`);
    } finally {
      // на адресе сервера: в ссылке его IP, имя сайта (sni) прежнее. Ссылку AmneziaWG служба собрала сразу с этим адресом
      if (ad) for (let i = out.length - 1; i >= from; i--) { if (out[i].proto !== PROTO.awg) { out[i].url = out[i].url.replace(`@${d}:`, () => `@${ad.addr}:`); if (ad.domain && out[i].proto !== PROTO.hy2 && out[i].proto !== PROTO.lave) out[i].url = out[i].url.replace(`&sni=${d}&`, () => `&sni=${ad.domain}&`) } }
    } }
    return out;
  }
  const links = (u, srv) => linkList(u, srv).filter((x) => !x.own).map((x) => x.url);

  // ---------- конфиг Xray для ноды ----------
  const nodeConfig = (n) => nodeParts(n).cfg;
  // Возвращает конфиг Xray ноды и, если через неё ходят по Lave, настройки её службы Lave с запасами форм людей
  function nodeParts(n) {
    const srv = server(), d = detect(), t = now(), fp = srv.fp || 'firefox';
    const lines = linesOn().filter((l) => usable(l, d) || laveSet(l, d));   // службе Lave настройки нужны раньше, чем она запустится
    const lv = [], stocks = {}, noStock = [], lk = nodeLave(n);
    const mine = lines.filter((l) => entry(l) === n.id), byKit = new Map();
    for (const l of mine) byKit.set(l.kit_id, (byKit.get(l.kit_id) || []).concat(l));
    const clients = [], vision = [], hy2 = [], xh = [], route = new Map();   // «сервер назначения|ключ выхода» → почты людей, которых туда вести
    const groups = new Map(), here = (email, e) => { const k = exits.key(e); (groups.get(k) || groups.set(k, { users: [], exit: e }).get(k)).users.push(email) };
    for (const u of users()) {
      if (userState(u, t) !== 'active') continue;
      for (const l of byKit.get(kitOf(u).id) || []) {
        const email = `mp-${u.id}-${l.id}`;
        if (l.proto === 'lave') {
          const st = lave.stockOf(u); if (!st) { noStock.push(u); continue }   // запас ещё собирается: человек появится на ноде следом
          lv.push({ auth: lineUuid(u.hy2, l.id), email, level: 0 }); stocks[u.id] = st;
        } else if (l.proto === 'hy2') hy2.push({ auth: lineUuid(u.hy2, l.id), email, level: 0 });
        else if (l.proto === 'xhttp' || l.proto === 'basalt') xh.push({ id: lineUuid(u.uuid, l.id), email, level: 0 });
        else (l.proto === 'vision' ? vision : clients).push({ id: lineUuid(u.uuid, l.id), flow: 'xtls-rprx-vision', email, level: 0 });
        const e = exits.eff(u, l);
        if (l.via === n.id) { const k = `${l.out}|${exits.key(e)}`; route.set(k, (route.get(k) || []).concat(email)) }
        else if (e) here(email, e);   // подключение кончается на этой ноде: выход здесь
      }
    }
    // другие ноды, которые ведут людей через эту как через сервер
    const from = new Set(lines.filter((l) => l.via && l.out === n.id).map((l) => l.via));
    for (const id of from) { const a = byId(id); if (!joined(a)) continue;
      for (const k of ['', ...linkKeys(a.id, n.id)]) {
        clients.push({ ...linkUser(a, k), flow: 'xtls-rprx-vision', level: 0 }); xh.push({ ...linkUser(a, k), level: 0 });
        const x = k && exits.byId(k.slice(1, -1)); if (x) here(linkUser(a, k).email, { id: x.id, fail: k.endsWith('b') ? 'block' : 'direct', udp: x.udp !== 0 });
      } }
    // HTTP/2 у сайта ноды — когда её страница его умеет (агент поставил python3-h2 и сказал об этом): иначе договорённость
    // о h2 упёрлась бы в страницу, которая его не понимает
    const h2 = !!J(n.info, {}).h2;
    const mirror = !!J(n.info, {}).mirror;   // на ноде работает её страница (mirror.py на 8081)
    const cert = { certificateFile: `/etc/letsencrypt/live/${n.domain}/fullchain.pem`, keyFile: `/etc/letsencrypt/live/${n.domain}/privkey.pem` };
    // к основному серверу — по XHTTP внутри Reality, если он его принимает: люди моста идут по одному-двум долгим
    // соединениям, а не по соединению на каждого, как у Vision
    const toMain = (tag, k) => {
      const user = { id: linkUser(n, k).id, flow: 'xtls-rprx-vision', encryption: 'none' }, { flow, ...xuser } = user;
      return srv.reality && srv.linkXh ? { tag, protocol: 'vless', settings: { vnext: [{ address: srv.domain, port: srv.ports.vision || 443, users: [xuser] }] }, streamSettings: xhttpStream(srv.domain, fp, srv.reality, srv.linkXh) }
        : { tag, protocol: 'vless', settings: { vnext: [{ address: srv.domain, port: srv.ports.vision || 443, users: [user] }] },
          streamSettings: srv.reality ? realityStream(srv.domain, fp, srv.reality) : { network: 'raw', security: 'tls', tlsSettings: { serverName: srv.domain, fingerprint: fp } } };
    };
    const outbounds = [{ tag: 'direct', protocol: 'freedom' }, { tag: 'block', protocol: 'blackhole' }, toMain('agent', '')];
    const rules = [{ inboundTag: ['agent'], outboundTag: 'agent' }, { ip: ['geoip:private'], outboundTag: 'block' }];
    // Мост в России: российские сайты выпускает сам, со своего адреса, за границу уходит только остальное.
    // Адрес сайта нода узнаёт из самого запроса (sniffing), имена сама не разрешает: чужой DNS не влияет на то, куда пойдёт человек
    const ru = !!n.ru_direct && route.size > 0;
    const sniff = ru ? { sniffing: { enabled: true, destOverride: ['http', 'tls', 'quic'], routeOnly: true } } : {};
    if (ru) rules.push({ domain: ['geosite:category-ru', 'domain:ru', 'domain:su', 'domain:xn--p1ai'], outboundTag: 'direct' }, { ip: ['geoip:ru'], outboundTag: 'direct' });
    for (const [key, emails] of route) {
      const [to, k] = [Number(key.split('|')[0]), key.split('|')[1]], b = to && byId(to), tag = `to-${to}${k ? '-' + k : ''}`;
      // к другой ноде — всегда XHTTP внутри Reality
      outbounds.push(b ? { tag, protocol: 'vless', settings: { vnext: [{ address: b.addr, port: 443, users: [{ id: linkUser(n, k).id, encryption: 'none' }] }] }, streamSettings: xhttpStream(sni(b), fp, b, b.xhttp_path) } : toMain(tag, k));
      rules.push({ user: emails, outboundTag: tag });
    }
    if (noStock.length) lave.needStocks(noStock);
    // служба Lave ноды: один вход, а дальше людей ведут те же пути и выходы, что и Xray ноды
    const laveCfg = !lk || !lv.length ? null : exits.parts({
      log: { loglevel: 'warning' },
      api: { tag: 'api', listen: LAVE_API, services: ['HandlerService', 'StatsService'] }, stats: {},
      policy: { levels: { 0: { statsUserUplink: true, statsUserDownlink: true, statsUserOnline: true } } },
      inbounds: [lave.inbound({ port: lk.port, cert: lk.cert, key: lk.key, clients: lv, stocks: 'lave-stocks.json', extra: sniff })],
      outbounds: structuredClone(outbounds.filter((o) => o.tag !== 'agent')), routing: { domainStrategy: 'AsIs', rules: structuredClone(rules.filter((r) => !r.inboundTag)) },
    }, [...groups.values()]);
    const cfg = exits.parts({
      log: { loglevel: 'warning' },
      api: { tag: 'api', listen: '127.0.0.1:10085', services: ['HandlerService', 'StatsService'] },
      stats: {},
      policy: { levels: { 0: { statsUserUplink: true, statsUserDownlink: true, statsUserOnline: true } } },
      inbounds: [{ tag: 'in', listen: '0.0.0.0', port: 443, protocol: 'vless', ...sniff, settings: { clients, decryption: 'none', fallbacks: [{ dest: gateTcp(n) ? GT_SOCK : XH_SOCK, xver: 1 }] },   // строка PROXY: вход xh узнаёт адрес человека, иначе видит сокет
        // с доменом Reality показывает проверяющему собственный сайт ноды: её же вход Vision с настоящим сертификатом
        streamSettings: { network: 'raw', security: 'reality', realitySettings: { dest: tls(n) ? `127.0.0.1:${VISION_PORT}` : `${n.mask}:443`, serverNames: [sni(n)], privateKey: n.priv, shortIds: [n.sid] } } },
      { tag: 'agent', listen: '127.0.0.1', port: AGENT_PORT, protocol: 'mixed', settings: { auth: 'noauth', udp: false } },
      { tag: 'xh', listen: `${XH_SOCK},0666`, protocol: 'vless', ...sniff, settings: { clients: xh, decryption: 'none' }, streamSettings: { network: 'xhttp', xhttpSettings: { path: '/' + n.xhttp_path, xPaddingBytes: PAD_ACCEPT },
        // адрес человека приходит строкой PROXY от входа Reality. Без неё у всех, кто ходит через ноду по XHTTP, устройством
        // значился 0.0.0.0 («это как», 30.11.2026), и счёт устройств для них не работал
        sockopt: { acceptProxyProtocol: true } } },
      // те же люди на входе с шифрованием: его получают чужие приложения (render), путь — продолжение пути обычного входа
      ...(!nodeEnc(n) ? [] : [{ tag: 'xhe', listen: `${XHE_SOCK},0666`, protocol: 'vless', ...sniff, settings: { clients: xh.map((c) => ({ ...c, flow: ENC_FLOW })), decryption: encKeys(db).dec },
        streamSettings: { network: 'xhttp', xhttpSettings: { path: '/' + encPath(n.xhttp_path) }, sockopt: { acceptProxyProtocol: true } } }]),
      ...(!tls(n) ? [] : [
        // Vision наружу (порт 8443) и Hysteria2 (UDP 443) — только когда в наборах есть такие подключения через эту ноду.
        // Иначе лишние открытые порты рядом с «сайтом» на 443 — примета (29.11.2026). Vision остаётся на 127.0.0.1: это сайт Reality
        { tag: 'vision', listen: mine.some((l) => l.proto === 'vision') ? '0.0.0.0' : '127.0.0.1', port: VISION_PORT, protocol: 'vless', ...sniff, settings: { clients: vision, decryption: 'none', fallbacks: h2 ? [{ alpn: 'h2', dest: 8082 }, { dest: 8081 }] : [{ dest: 8081 }] },   // не VPN — на страницу-заглушку
          streamSettings: { network: 'raw', security: 'tls', tlsSettings: { minVersion: '1.2', alpn: h2 ? ['h2', 'http/1.1'] : ['http/1.1'], certificates: [cert] } } },
        ...(!mine.some((l) => l.proto === 'hy2') ? [] : [{ tag: 'hy2', listen: '0.0.0.0', port: 443, protocol: 'hysteria', ...sniff, settings: { version: 2, clients: hy2 },
          streamSettings: { network: 'hysteria', security: 'tls', tlsSettings: { serverName: n.domain, alpn: ['h3'], certificates: [{ usage: 'encipherment', ...cert }] },
            // маскировка: посторонний, пришедший по HTTP/3, получает ту же страницу ноды, что и по TCP. Без неё Hysteria2
            // отвечает 404, а с 1.11.9 сайт сам зовёт браузеры на HTTP/3 (Alt-Svc) — админка через ноду открывалась с 404
            hysteriaSettings: { version: 2, ...(mirror ? { masquerade: { type: 'proxy', url: 'http://127.0.0.1:8081', rewriteHost: false } } : {}) }, finalmask: { quicParams: { congestion: 'bbr' } } } }])])],
      outbounds, routing: { domainStrategy: 'AsIs', rules },
    }, [...groups.values()]);
    return { cfg, lave: laveCfg && { conf: JSON.stringify(laveCfg, null, 1), stocks: JSON.stringify(stocks) } };
  }

  // ---------- отчёт ноды ----------
  const addUp = db.prepare('UPDATE users SET up = up + ?, down = down + ?, last_active = ? WHERE id = ?');
  const addDay = db.prepare('INSERT INTO traffic_daily (user_id, day, up, down) VALUES (?, ?, ?, ?) ON CONFLICT(user_id, day) DO UPDATE SET up = up + excluded.up, down = down + excluded.down');
  const addNode = db.prepare('INSERT INTO node_daily (node_id, day, bytes) VALUES (?, ?, ?) ON CONFLICT(node_id, day) DO UPDATE SET bytes = bytes + excluded.bytes');
  function report(n, b) {
    const t = now(), day = dayOf(t), sum = {};
    for (const blob of [].concat(b.stats || [])) for (const s of blob?.stat || []) {
      const m = /^user>>>mp-(\d+)(?:-\d+)?>>>traffic>>>(uplink|downlink)$/.exec(s.name); if (!m) continue;
      const r = sum[m[1]] ||= { up: 0, down: 0 }; r[m[2] === 'uplink' ? 'up' : 'down'] += Number(s.value || 0);
    }
    let bytes = 0;
    tx(db, () => {
      for (const [id, v] of Object.entries(sum)) if (v.up || v.down) { addUp.run(v.up, v.down, t, Number(id)); addDay.run(Number(id), day, v.up, v.down); bytes += v.up + v.down }
      if (bytes) addNode.run(n.id, day, bytes);
    });
    const ips = {};
    for (const [email, v] of Object.entries(b.ips || {})) { const m = /^mp-(\d+)(?:-\d+)?$/.exec(email); if (m) Object.assign(ips[m[1]] ||= {}, v?.ips || {}) }
    online.set(n.id, { at: t, ips });
    const un = (v) => v ? Buffer.from(String(v), 'base64').toString('utf8').slice(0, 400) : '';
    db.prepare('UPDATE nodes SET seen_at = ?, info = ? WHERE id = ?').run(t, JSON.stringify({ xray: String(b.xray || '').slice(0, 20), load: String(b.load || '').slice(0, 8), active: b.active === 'active', err: un(b.err), cert: cleanHost(b.cert), cert_err: un(b.cert_err), v: Number(b.v) || 1, mirror: Number(b.mirror) === 1, gate: Number(b.gate) === 1, gcap: Number(b.gcap) || 0, lave: Number(b.lave) === 1, h2: Number(b.h2) === 1, url: String(b.url || '').slice(0, 200) }), n.id);
  }
  // Кто сейчас подключён через ноды: добавляется к тем, кого видит Xray этого сервера
  function onlineMap() {
    const t = now(), res = {};
    for (const [, o] of online) if (t - o.at < SEEN) for (const [id, ips] of Object.entries(o.ips)) Object.assign(res[id] ||= {}, ips);
    return res;
  }

  // ---------- что отдаём ноде ----------
  const script = (f) => readFileSync(new URL(f, import.meta.url), 'utf8');
  const base = () => `https://${server().domain}/s/_n`;
  // Домен меняют: нодам заранее отдаём будущий адрес, иначе после смены они остались бы на прежнем без связи
  const nextBase = () => { const d = cleanHost(getSetting(db, 'next_domain', '')); return d && d !== server().domain ? `https://${d}/s/_n` : '' };
  // Все ноды, что на связи, уже получили будущий адрес? (отчёт пришёл после объявления)
  const announced = (since) => all().filter((n) => joined(n) && now() - n.seen_at < SEEN).every((n) => n.seen_at >= since && (J(n.info, {}).v || 1) >= 4);
  // ---------- ворота ноды (Basalt) ----------
  // Сборки ворот лежат рядом с сервером (их кладёт установка из выпуска), нода качает свою через основной сервер.
  // Подпись = сборка + настройки: сменилось то или другое — агент ноды поставит заново и перезапустит
  const GATE_DIR = process.env.MP_GATE_DIR ? new URL('file:///' + process.env.MP_GATE_DIR.replace(/\\/g, '/').replace(/\/?$/, '/')) : new URL('../gate/', import.meta.url);
  const gateFile = (arch) => new URL(`monolit-gate-linux-${arch}`, GATE_DIR);
  const gateShas = new Map();
  const gateSha = (arch) => {
    try {
      const m = statSync(gateFile(arch)).mtimeMs, c = gateShas.get(arch);
      if (c?.m === m) return c.sha;
      const s = createHash('sha256').update(readFileSync(gateFile(arch))).digest('hex'); gateShas.set(arch, { m, sha: s }); return s;
    } catch { return '' }
  };
  const gateReady = () => !!gateSha('amd64');
  const gateConf = (n) => JSON.stringify({ listen: '0.0.0.0:443', cert: `/etc/letsencrypt/live/${n.domain}/fullchain.pem`, key: `/etc/letsencrypt/live/${n.domain}/privkey.pem`,
    path: '/' + n.xhttp_path, tunnel: 'unix:' + XH_SOCK, proxy: true, page: 'http://127.0.0.1:8081', h2: 'unix:' + GT_SOCK, h2Proxy: true,
    ...(nodeEnc(n) ? { path2: '/' + encPath(n.xhttp_path), tunnel2: 'unix:' + XHE_SOCK } : {}) });
  // ворота ноды работают и умеют вход по TCP (агент спросил у сборки): только тогда Reality ведёт клиентов XHTTP через них
  const gateTcp = (n) => { const i = J(n.info, {}); return n.udp === 'basalt' && tls(n) && !!i.gate && i.gcap >= 2 };
  // у ноды есть вход XHTTP с шифрованием: её ворота стоят на пути по TCP и умеют второй путь (сборка сказала 3)
  const nodeEnc = (n) => gateTcp(n) && J(n.info, {}).gcap >= 3;
  const gateSig = (n, arch) => n.udp === 'basalt' && tls(n) && gateSha(arch) ? sha(gateSha(arch) + gateConf(n)).slice(0, 16) : '-';

  // Lave через ноду только что выбрали: порт, сертификат и запасы форм людей готовим сразу, а не когда нода придёт
  // за настройками. Иначе каждый шаг ждал её следующего опроса (30 с), и подключение полторы минуты числилось нерабочим
  async function prepLave() {
    const ls = linesOn().filter((l) => entry(l) && l.proto === 'lave'); if (!ls.length || !laveReady()) return;
    for (const id of new Set(ls.map(entry))) { const n = byId(id); if (n && joined(n) && J(n.info, {}).v >= 6) await ensureNodeLave(n) }
    lave.needStocks(users().filter((u) => forUser(u).some((l) => entry(l) && l.proto === 'lave')));
  }

  // Что открыто снаружи на каждом адресе сервера: порты отмеченных протоколов. Порт службы, привязанной к этому адресу
  // своей настройкой (Lave, AmneziaWG), открыт всегда: иначе добавление адреса в список закрыло бы работающий вход.
  // Когда входы Xray и ворота слушают один свой адрес (способ «Второй IP»), их порты с дополнительного адреса
  // пробрасываются на него (to, ftcp, fudp): иначе пакеты на новый адрес никто бы не принял
  const wantDomain = new Set();   // адреса, которым прямо сейчас выпускается сертификат: проверке нужен порт 80
  function fwAddrs() {
    const d = detect();
    return addrs().filter(addrLive).map((a) => {
      const ps = addrProtos(a), tcp = new Set(), udp = new Set(), bind = net()?.bind || '', via = !!bind && bind !== a.addr;
      if (ps.includes('vision') && d.vision) tcp.add(d.vision.port || 443);
      if (ps.includes('xhttp') && d.xhttp) tcp.add(443);
      if (ps.includes('hy2') && d.hy2) udp.add(d.hy2.port || 443);
      if (ps.includes('basalt') && d.basalt) { udp.add(d.basalt.port || 443); if (d.xhttp) tcp.add(443) }   // Basalt — это и запасной путь по TCP
      const fwd = via && (tcp.size || udp.size) ? { to: bind, ftcp: [...tcp], fudp: [...udp] } : {};
      if (tcp.has(443) || a.domain || wantDomain.has(a.id)) tcp.add(80);   // сайт с 443 без 80 не бывает: там переадресация на https (nginx слушает 80 на всех адресах)
      if ((ps.includes('awg') || boundIp(awg) === a.addr) && d.awg?.port) udp.add(d.awg.port);
      if ((ps.includes('lave') || boundIp(lave) === a.addr) && d.lave?.port) udp.add(d.lave.port);
      return { ip: a.addr, tcp: [...tcp], udp: [...udp], open: !!a.open, ...fwd };
    });
  }
  // Где слушают Lave и AmneziaWG. Отдельного поля «адрес» у них больше нет: адреса задаются в одном месте, галочкой
  // протокола в карточке адреса. Служба слушает адрес входов сервера (способ «Второй IP»; иначе все адреса), а когда
  // протокол отмечен на дополнительном адресе — все адреса: лишнее на дополнительных закрывает файрвол (fwAddrs).
  // Привязка к дополнительному адресу из прежних настроек переносится: адрес появляется в списке серверов с этим
  // протоколом, подключения этого сервера с таким протоколом переходят на него — люди ходят туда же, куда ходили
  async function bindServices() {
    const n = net(); if (!n?.ips?.length) return;
    for (const [p, svc] of [['lave', lave], ['awg', awg]]) {
      if (!svc?.set) continue;
      const ip = boundIp(svc);
      if (ip && !(n.main || []).includes(ip) && n.ips.includes(ip)) {
        let a = addrs().find((x) => x.addr === ip);
        if (!a) a = byId(db.prepare("INSERT INTO nodes (name, kind, addr, protos, open, priv, pub, sid, link_uuid, created_at) VALUES (?, 'addr', ?, '[]', 1, '', '', '', '', ?)").run(ip, ip, now()).lastInsertRowid);
        db.prepare('UPDATE nodes SET protos = ? WHERE id = ?').run(JSON.stringify([...new Set([...addrProtos(a), p])]), a.id);
        const moved = db.prepare('UPDATE kit_lines SET out = ? WHERE out = 0 AND via = 0 AND proto = ?').run(a.id, p).changes;
        log(`${PROTO[p]}: адрес ${ip} перенесён в серверы${moved ? ', подключений переведено: ' + moved : ''}`);
      }
      const want = addrs().some((a) => addrLive(a) && addrProtos(a).includes(p)) ? '' : n.bind || '';
      if (want !== ip) { const r = await svc.set({ ip: want }); if (r?.error) log(`${PROTO[p]}: адрес не сменён:`, r.error); else log(`${PROTO[p]}: слушает ${want || 'все адреса сервера'}`) }
    }
  }
  // адреса сервера, которые ещё можно добавить: внешние, не основные, не занятые другой строкой
  function freeIps() {
    const n = net(); if (!n?.ips) return [];
    const used = new Set([...(n.main || []), ...db.prepare("SELECT addr FROM nodes WHERE addr != ''").all().map((x) => x.addr)]);
    return n.ips.filter((ip) => isV4(ip) && !PRIVATE_V4.test(ip) && !used.has(ip));
  }

  // ---------- служба Lave ноды ----------
  // Сборка лежит рядом со сборками ворот. Нода качает её, настройки и запасы форм через основной сервер; подписей две:
  // сборки и настроек с запасами — чтобы из-за нового человека нода не качала сборку заново
  const laveFile = (arch) => new URL(`monolit-lave-linux-${arch}`, GATE_DIR);
  const laveShas = new Map();
  const laveSha = (arch) => {
    try {
      const m = statSync(laveFile(arch)).mtimeMs, c = laveShas.get(arch);
      if (c?.m === m) return c.sha;
      const s = createHash('sha256').update(readFileSync(laveFile(arch))).digest('hex'); laveShas.set(arch, { m, sha: s }); return s;
    } catch { return '' }
  };
  const laveReady = () => !!laveSha('amd64') || !!laveSha('arm64');
  const laveSigs = (n, arch) => { const p = laveSha(arch) && nodeParts(n).lave; return p ? `${laveSha(arch).slice(0, 16)} ${sha(p.conf + p.stocks).slice(0, 16)}` : '- -' };
  // через ноду решили ходить по Lave: ей нужны порт и сертификат. Один раз; сертификат выпускает сборка службы
  async function ensureNodeLave(n) {
    if (nodeLave(n) || !linesOn().some((l) => entry(l) === n.id && l.proto === 'lave')) return;
    try { const k = await lave.keys(); db.prepare('UPDATE nodes SET lave = ? WHERE id = ?').run(JSON.stringify({ port: randomInt(40000, 60000), ...k }), n.id); log(`нода «${n.name}»: ${PROTO.lave} настроен`) }
    catch (e) { log(`нода «${n.name}»: ${PROTO.lave} не настроен:`, e.message) }
  }

  const command = (tok) => `bash <(curl -fsSL ${base()}/install.sh) --join ${tok}`;
  async function http(req, res, sub, h) {
    const text = (code, body) => h.send(res, code, body, { 'content-type': 'text/plain; charset=utf-8' });
    if (sub === 'install.sh' && req.method === 'GET') return text(200, script('./node-install.sh').replaceAll('__URL__', base()));
    if (sub === 'agent.sh' && req.method === 'GET') return text(200, script('./node-agent.sh'));
    if (sub === 'mirror.py' && req.method === 'GET') return text(200, script('./node-mirror.py'));
    if (sub === 'page.html' && req.method === 'GET') return h.send(res, 200, PAGE, { 'content-type': 'text/html; charset=utf-8' });
    const gm = /^gate-(amd64|arm64)$/.exec(sub);
    if (gm && req.method === 'GET') { try { return h.send(res, 200, readFileSync(gateFile(gm[1])), { 'content-type': 'application/octet-stream' }) } catch { return text(404, 'not found') } }
    const lm = /^lave-(amd64|arm64)$/.exec(sub);
    if (lm && req.method === 'GET') { try { return h.send(res, 200, readFileSync(laveFile(lm[1])), { 'content-type': 'application/octet-stream' }) } catch { return text(404, 'not found') } }
    if ((sub === 'lave.json' || sub === 'lave-stocks.json') && req.method === 'GET') {   // настройки и запасы — только самой ноде, по её ключу
      const [id, key] = String(req.headers['x-node-key'] || '').split('.'), n = byId(id);
      if (!n || !n.key_hash || !key || !same(sha(key), n.key_hash)) return text(403, 'нет такой ноды');
      const p = nodeParts(n).lave; if (!p) return text(404, 'not found');
      return h.send(res, 200, sub === 'lave.json' ? p.conf : p.stocks, { 'content-type': 'application/json' });
    }
    if (sub === 'gate.json' && req.method === 'GET') {   // в настройках путь туннеля — только самой ноде, по её ключу
      const [id, key] = String(req.headers['x-node-key'] || '').split('.'), n = byId(id);
      if (!n || !n.key_hash || !key || !same(sha(key), n.key_hash)) return text(403, 'нет такой ноды');
      return h.send(res, 200, gateConf(n), { 'content-type': 'application/json' });
    }
    if (sub === 'join' && req.method === 'POST') {
      const tok = (await h.readRaw(req, 200)).trim();
      const n = tok.length >= 12 && db.prepare('SELECT * FROM nodes WHERE join_hash = ?').get(sha(tok));
      if (!n) return text(403, 'Ключ не подошёл или уже использован. Возьмите новую команду в админке');
      const key = token(24);
      db.prepare("UPDATE nodes SET join_hash = '', key_hash = ?, addr = ?, seen_at = ? WHERE id = ?").run(sha(key), h.ipOf(req), now(), n.id);
      log(`нода «${n.name}» подключилась с ${h.ipOf(req)}`);
      h.changed(); return text(200, `${n.id}.${key}`);
    }
    if (sub === 'sync' && req.method === 'POST') {
      const [id, key] = String(req.headers['x-node-key'] || '').split('.'), n = byId(id);
      if (!n || !n.key_hash || !key || !same(sha(key), n.key_hash)) return text(403, 'нет такой ноды');
      const b = J(await h.readRaw(req, 4e6), null); if (!b) return text(400, 'плохой отчёт');
      const ip = nodeAddr(b.ip, h.ipOf(req), ownAddrs());
      if (ip && ip !== n.addr) { db.prepare('UPDATE nodes SET addr = ? WHERE id = ?').run(ip, n.id); log(`нода «${n.name}»: адрес сменился на ${ip}`) }
      report(n, b);
      // запасы форм досчитываются секунды: подождать их здесь быстрее, чем отдать ноде пустое до следующего опроса
      if (b.v >= 6) { await prepLave(); await lave.settle?.(15000) }
      const cur = byId(n.id), cfg = JSON.stringify(nodeConfig(cur), null, 2), sig = sha(cfg).slice(0, 16), arch = b.arch === 'arm64' ? 'arm64' : 'amd64';
      // агент второй версии получает в первой строке ещё домен (для сертификата) и подпись свежего агента (обновится сам),
      // четвёртой — адрес этого сервера и адрес, на который он переезжает (смена домена): нода перейдёт сама
      // пятой — ещё подпись ворот («-» — ворота не нужны), шестой — подписи службы Lave: сборки и настроек («- -» — не нужна)
      const head = b.v >= 6 ? `${sig} ${cur.domain || '-'} ${sha(script('./node-agent.sh')).slice(0, 16)} ${base()} ${nextBase() || '-'} ${gateSig(cur, arch)} ${laveSigs(cur, arch)}`
        : b.v >= 5 ? `${sig} ${cur.domain || '-'} ${sha(script('./node-agent.sh')).slice(0, 16)} ${base()} ${nextBase() || '-'} ${gateSig(cur, b.arch === 'arm64' ? 'arm64' : 'amd64')}`
        : b.v >= 4 ? `${sig} ${cur.domain || '-'} ${sha(script('./node-agent.sh')).slice(0, 16)} ${base()} ${nextBase() || '-'}`
        : b.v >= 2 ? `${sig} ${cur.domain || '-'} ${sha(script('./node-agent.sh')).slice(0, 16)}` : sig;
      return text(200, sig === b.sig ? head : `${head}\n${cfg}`);
    }
    return text(404, 'not found');
  }

  // ---------- админка ----------
  const dayBytes = (id) => Number(db.prepare('SELECT bytes FROM node_daily WHERE node_id = ? AND day = ?').get(id, dayOf(now()))?.bytes || 0);
  function state() {
    const t = now(), d = detect(), o = onlineMap();
    const count = db.prepare('SELECT kit_id, COUNT(*) AS n FROM users GROUP BY kit_id').all(), def = defKit();
    return {
      main: { day: Number(db.prepare('SELECT SUM(up + down) AS s FROM traffic_daily WHERE day = ?').get(dayOf(t))?.s || 0), protos: LOCAL.filter((k) => d[k]), reality: !!d.vision?.reality,
        // порты входов — для списка протоколов в админке: какой протокол на каком порту, помнить не нужно
        ports: { vision: ['TCP', d.vision?.port || 443], xhttp: ['TCP', 443], hy2: ['UDP', d.hy2?.port || 443], awg: ['UDP', d.awg?.port || 0], lave: ['UDP', d.lave?.port || 0], basalt: ['UDP и TCP', d.basalt?.port || 443] } },
      node_ports: { reality: ['TCP', 443], xhttp: ['TCP', 443], vision: ['TCP', VISION_PORT], hy2: ['UDP', 443], basalt: ['UDP', 443] },
      lave_ready: laveReady(),
      proto_names: PROTO,   // названия протоколов для интерфейса — отсюда, чтобы менять в одном месте
      nodes: all().map((n) => { const i = J(n.info, {}), on = online.get(n.id);
        return { id: n.id, name: n.name, addr: n.addr, mask: n.mask, domain: n.domain, ru_direct: !!n.ru_direct, udp: n.udp === 'basalt' ? 'basalt' : 'hy2', gate: !!i.gate, lave: !!i.lave, lave_port: nodeLave(n)?.port || 0, tls: tls(n), cert_err: n.domain && !tls(n) ? i.cert_err || '' : '', old_agent: joined(n) && !!n.seen_at && !!i.xray && !(i.v >= 2), joined: joined(n), waiting: !!n.join_hash, seen: n.seen_at, up: joined(n) && t - n.seen_at < SEEN, xray: i.xray || '', load: i.load || '', xray_ok: i.active !== false, err: i.err || '',
          online: on && t - on.at < SEEN ? Object.keys(on.ips).length : 0, day: dayBytes(n.id) } }),
      // адреса этого сервера — в том же списке серверов, с пометкой kind: набор выбирает их как сервер
      addrs: addrs().map((a) => ({ id: a.id, kind: 'addr', name: a.name, addr: a.addr, domain: a.domain || '', protos: addrProtos(a), open: !!a.open, live: addrLive(a) })),
      addr_domain: { can: !!server().reality, cf: !!cf() },
      free_ips: freeIps(),
      gate_ready: gateReady(),
      sub_hosts: subHosts(),
      kits: kits().map((k) => ({ id: k.id, name: k.name, title: k.title, support_url: k.support_url, sub_via: k.sub_via || '', sub_host: subHost(k), is_default: k.id === def.id, users: count.filter((c) => c.kit_id === k.id || (k.id === def.id && !kits().some((x) => x.id === c.kit_id))).reduce((s, c) => s + c.n, 0),
        lines: linesOf(k.id).map((l) => ({ id: l.id, name: l.name, out: l.out, via: l.via, proto: l.proto, on: !!l.enabled, exit: l.exit_id, exit_fail: l.exit_fail, problem: whyNot(l, d),
          // служба Lave на ноде поднимается (нода качает сборку и отчитается за минуту): это не поломка
          starting: l.proto === 'lave' && !!entry(l) && !usable(l, d) && laveSet(l, d) && laveReady() && J(byId(entry(l)).info, {}).v >= 6 })) })),
      online: o,
    };
  }
  // Ноды, по домену которых открываются админка и подписки этого сервера (страница ноды пересылает запросы сюда)
  // Домен ноды, через которую раздаются ссылки на подписки: первая подключённая нода со своей страницей. Постоянно,
  // без оглядки на «была на связи минуту назад»: иначе ссылка у человека менялась бы при каждом перезапуске ноды
  // У набора можно выбрать сервер для ссылки сам (kit.sub_via): '0' — основной, id — конкретная нода. Выбранная нода
  // осталась без страницы — возвращаемся к правилу по умолчанию, ссылка не должна вести в никуда
  const paged = (n) => joined(n) && tls(n) && !!J(n.info, {}).mirror;
  // у адреса сервера со своим именем страница та же, что у сервера: туда ведёт TCP 443 этого адреса
  const pagedAddr = (a) => isAddr(a) && !!a.domain && addrLive(a) && addrProtos(a).some((p) => ['vision', 'xhttp', 'basalt'].includes(p));
  const subHosts = () => [...all().filter(paged), ...addrs().filter(pagedAddr)].map((n) => ({ id: n.id, name: n.name, host: n.domain }));
  const subHost = (kit) => {
    const v = String(kit?.sub_via ?? '');
    if (v === '0') return '';
    const own = v && byId(v);
    return (own && (paged(own) || pagedAddr(own)) ? own : all().find(paged))?.domain || '';
  };
  const mirrors = () => all().filter((n) => joined(n) && tls(n) && J(n.info, {}).mirror && now() - n.seen_at < SEEN).map((n) => ({ name: n.name, host: n.domain }));
  const cleanName = (v, max) => String(v ?? '').trim().slice(0, max);
  function cleanLine(b, old) {
    const out = b.out !== undefined ? Number(b.out) || 0 : old?.out || 0, via = b.via !== undefined ? Number(b.via) || 0 : old?.via || 0;
    if (out && !byId(out)) return { error: 'Нет такого сервера' };
    if (via && !byId(via)) return { error: 'Нет такой ноды для моста' };
    if (via && via === out) return { error: 'Мост и сервер должны быть разными' };
    const oa = out && isAddr(byId(out)) ? byId(out) : null;
    if (via && isAddr(byId(via))) return { error: 'Мостом может быть только нода' };
    if (oa && via) return { error: 'К адресу этого сервера мост не нужен' };
    if (oa && !addrProtos(oa).length) return { error: `На адресе «${oa.name}» не включён ни один протокол` };
    const e = oa ? 0 : via || out, want = oa && !addrProtos(oa).includes(b.proto ?? old?.proto) ? addrProtos(oa)[0] : b.proto ?? old?.proto;
    const proto = e ? (want === 'lave' ? 'lave' : NODE_TLS.includes(want) && byId(e).domain ? want : want === 'xhttp' ? 'xhttp' : 'reality') : LOCAL.includes(want) ? want : 'vision';
    const nm = (id) => id ? byId(id).name : server().name;
    const name = cleanName(b.name ?? old?.name, 40) || (via ? `${nm(out)} через «${nm(via)}»` : e ? nm(out) : `${nm(oa ? out : 0)} ${PROTO[proto]}`);
    const x = exits.pick(b, old); if (x.error) return x;
    return { out, via, proto, name, ...x, exit_id: WG(proto) && !e ? 0 : x.exit_id };   // на ноде Lave ведёт людей теми же путями, что её Xray: выход задать можно
  }
  function newKeys() {
    const { publicKey, privateKey } = generateKeyPairSync('x25519');
    return { priv: privateKey.export({ format: 'jwk' }).d, pub: publicKey.export({ format: 'jwk' }).x, sid: randomBytes(8).toString('hex') };
  }
  async function api(req, res, path, h) {
    const M = req.method, ok = async (extra = {}, full = true) => { if (full) { await prepLave(); await h.sync() } return h.json(res, 200, { ...extra, ...h.state() }) };
    const bad = (error, code = 400) => h.json(res, code, { error });
    let m;
    // правила файрвола по адресам ставит помощник; не поставил — изменение не сохраняется
    const fw = async (undo) => { const r = await (h.firewall?.() ?? { ok: true }); if (r.ok === false) { undo(); return r.error || 'Помощник на сервере не ответил' } return '' };
    if (path === '/api/nodes' && M === 'POST') {
      const nb = await h.readBody(req);
      if (nb.kind === 'addr') {   // ещё один адрес этого сервера
        await h.look?.();
        const ip = String(nb.ip || '').trim(), free = freeIps();
        if (!free.includes(ip)) return bad(free.length ? 'Выберите адрес из списка' : 'Свободных адресов на сервере нет');
        const id = Number(db.prepare("INSERT INTO nodes (name, kind, addr, protos, open, priv, pub, sid, link_uuid, created_at) VALUES (?, 'addr', ?, '[]', 1, '', '', '', '', ?)").run(cleanName(nb.name, 24) || ip, ip, now()).lastInsertRowid);
        const err = await fw(() => db.prepare('DELETE FROM nodes WHERE id = ?').run(id)); if (err) return bad(err);
        log(`адрес ${ip} добавлен в серверы`); return ok({ node: id }, false);
      }
      const name = cleanName(nb.name, 24); if (!name) return bad('Нужно название');
      if (!server().domain) return bad('Сначала задайте домен сервера в разделе «Адрес»');
      const k = newKeys(), tok = token(12);
      const id = db.prepare('INSERT INTO nodes (name, join_hash, priv, pub, sid, link_uuid, xhttp_path, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)').run(name, sha(tok), k.priv, k.pub, k.sid, newUuid(), xhPath(), now()).lastInsertRowid;
      return ok({ node: Number(id), command: command(tok) }, false);
    }
    if ((m = /^\/api\/nodes\/(\d+)(\/token|\/check)?$/.exec(path))) {
      const n = byId(m[1]); if (!n) return bad('Нет такой ноды', 404);
      // открывается ли адрес из России и нет ли его в выгрузке блокировок
      if (m[2] === '/check' && M === 'POST' && isAddr(n)) {
        if (!h.inspect) return bad('Сервер не умеет проверять адреса');
        return h.json(res, 200, { check: await h.inspect(n.addr, !!fwAddrs().find((x) => x.ip === n.addr)?.tcp.includes(443)) });
      }
      if (m[2] === '/token' && M === 'POST') { const tok = token(12); db.prepare('UPDATE nodes SET join_hash = ? WHERE id = ?').run(sha(tok), n.id); return ok({ command: command(tok) }, false) }
      if (isAddr(n)) {
        if (m[2]) return bad('Нет такого действия', 404);
        if (M === 'PATCH') {
          const b = await h.readBody(req), name = b.name !== undefined ? cleanName(b.name, 24) || n.name : n.name;
          const protos = b.protos !== undefined ? LOCAL.filter((p) => [].concat(b.protos).includes(p)) : addrProtos(n), open = b.open !== undefined ? (b.open ? 1 : 0) : n.open;
          db.prepare('UPDATE nodes SET name = ?, protos = ?, open = ? WHERE id = ?').run(name, JSON.stringify(protos), open, n.id);
          const err = await fw(() => db.prepare('UPDATE nodes SET name = ?, protos = ?, open = ? WHERE id = ?').run(n.name, n.protos, n.open, n.id)); if (err) return bad(err);
          await bindServices();
          // своё имя сайта: A-запись (сама, если домен в подключённой зоне Cloudflare), сертификат, сайт nginx, вход Reality, ворота
          if (b.domain !== undefined && String(b.domain || '').trim().toLowerCase() !== (n.domain || '')) {
            const dom = String(b.domain || '').trim() ? cleanHost(b.domain) : '';
            if (dom === null || (String(b.domain || '').trim() && !dom)) return bad('Домен выглядит так: se2.example.ru');
            const names = (skip) => addrs().filter((a) => a.id !== skip && a.domain).map((a) => a.domain);
            if (dom) {
              if (!server().reality) return bad('Своё имя у адреса бывает, когда основной вход сервера — Reality');
              if (dom === server().domain || names(n.id).includes(dom) || all().some((x) => x.domain === dom)) return bad('Этот домен уже занят');
              if (!h.addrDomains) return bad('Сервер не умеет выпускать сертификаты для адресов');
              let viaCf = false;
              if (h.cf?.on()) { try { await h.cf.setA(dom, n.addr); viaCf = true } catch (e) { if (!/не видит зону/.test(e.message)) return bad(e.message) } }
              if (!viaCf) { const a = await h.resolve?.(dom).catch(() => []) || []; if (!a.includes(n.addr)) return bad(`A-запись ${dom} должна указывать на ${n.addr}${a.length ? ', сейчас там ' + a.join(', ') : ''}`) }
              wantDomain.add(n.id);
              try {
                const f = await h.firewall?.(); if (f?.ok === false) return bad(f.error || 'Помощник на сервере не ответил');
                const e2 = await h.addrDomains([...names(n.id), dom], dom); if (e2) return bad(e2);
                db.prepare('UPDATE nodes SET domain = ? WHERE id = ?').run(dom, n.id);
                log(`адрес ${n.addr}: имя сайта ${dom}${viaCf ? ', A-запись поставлена в Cloudflare' : ''}`);
              } finally { wantDomain.delete(n.id); await h.firewall?.() }
            } else {
              const e2 = await h.addrDomains?.(names(n.id), ''); if (e2) return bad(e2);
              db.prepare("UPDATE nodes SET domain = '' WHERE id = ?").run(n.id); await h.firewall?.();
              log(`адрес ${n.addr}: своё имя сайта убрано`);
            }
          }
          return ok();
        }
        if (M === 'DELETE') {
          db.prepare('DELETE FROM kit_lines WHERE out = ?').run(n.id); db.prepare('DELETE FROM nodes WHERE id = ?').run(n.id);
          if (n.domain) await h.addrDomains?.(addrs().filter((a) => a.domain).map((a) => a.domain), '');
          await bindServices(); await h.firewall?.(); log(`адрес ${n.addr} убран из серверов`); return ok();
        }
      }
      if (!m[2] && M === 'PATCH') {
        const b = await h.readBody(req), name = b.name !== undefined ? cleanName(b.name, 24) || n.name : n.name, mask = b.mask !== undefined ? cleanHost(b.mask) : n.mask;
        if (!mask) return bad('Сайт для маскировки выглядит так: ya.ru');
        let domain = n.domain;
        if (b.domain !== undefined && String(b.domain).trim() !== n.domain) {
          domain = String(b.domain).trim() ? cleanHost(b.domain) : '';
          if (String(b.domain).trim() && !domain) return bad('Домен выглядит так: msk.example.ru');
          if (domain) {
            if (!n.addr) return bad('Домен задаётся после того, как нода подключится');
            const a = await h.resolve(domain);
            if (!a.includes(n.addr)) return bad(a.length ? `Домен смотрит на ${a.join(', ')}, а нода на ${n.addr}. Поправьте запись A в DNS` : `У домена нет записи A. Создайте её на адрес ${n.addr}`);
          }
        }
        const ru = b.ru_direct !== undefined ? (b.ru_direct ? 1 : 0) : n.ru_direct;
        const udp = b.udp !== undefined ? (b.udp === 'basalt' ? 'basalt' : 'hy2') : (n.udp || 'hy2');
        if (udp === 'basalt' && n.udp !== 'basalt' && !gateReady()) return bad('В этой установке нет ворот: обновите сервер до свежего релиза');
        db.prepare('UPDATE nodes SET name = ?, mask = ?, domain = ?, ru_direct = ?, udp = ? WHERE id = ?').run(name, mask, domain, ru, udp, n.id); return ok({}, false);
      }
      if (!m[2] && M === 'DELETE') {
        db.prepare('DELETE FROM kit_lines WHERE out = ? OR via = ?').run(n.id, n.id); db.prepare('DELETE FROM nodes WHERE id = ?').run(n.id); db.prepare('DELETE FROM node_daily WHERE node_id = ?').run(n.id);
        online.delete(n.id); await xray.removeClient('vision', LINK(n.id)).catch(() => {}); await xray.removeClient('linkXh', LINK(n.id)).catch(() => {}); log(`нода «${n.name}» убрана`); return ok();
      }
    }
    // наборы людей разом: { kits: { id человека: id набора } }
    if (path === '/api/kits/assign' && M === 'POST') {
      const b = (await h.readBody(req)).kits || {};
      for (const [uid, kid] of Object.entries(b)) db.prepare('UPDATE users SET kit_id = ? WHERE id = ?').run(pickKit(kid), Number(uid) || 0);
      return ok();
    }
    if (path === '/api/kits' && M === 'POST') {
      const name = cleanName((await h.readBody(req)).name, 24); if (!name) return bad('Нужно название');
      return ok({ kit: Number(db.prepare('INSERT INTO kits (name) VALUES (?)').run(name).lastInsertRowid) }, false);
    }
    if ((m = /^\/api\/kits\/(\d+)(\/lines|\/order|\/users)?$/.exec(path))) {
      const k = db.prepare('SELECT * FROM kits WHERE id = ?').get(Number(m[1])); if (!k) return bad('Нет такого набора', 404);
      if (!m[2] && M === 'PATCH') {
        const b = await h.readBody(req);
        if (b.name !== undefined) db.prepare('UPDATE kits SET name = ? WHERE id = ?').run(cleanName(b.name, 24) || k.name, k.id);
        if (b.title !== undefined) db.prepare('UPDATE kits SET title = ? WHERE id = ?').run(cleanName(b.title, 40), k.id);
        if (b.support_url !== undefined) db.prepare('UPDATE kits SET support_url = ? WHERE id = ?').run(cleanName(b.support_url, 200), k.id);
        if (b.sub_via !== undefined) { const v = String(b.sub_via); if (v !== '' && v !== '0' && !subHosts().some((x) => String(x.id) === v)) return bad('У этого сервера нет своей страницы'); db.prepare('UPDATE kits SET sub_via = ? WHERE id = ?').run(v, k.id) }
        if (b.is_default) { db.exec('UPDATE kits SET is_default = 0'); db.prepare('UPDATE kits SET is_default = 1 WHERE id = ?').run(k.id) }
        return ok();
      }
      if (!m[2] && M === 'DELETE') {
        if (k.id === defKit().id) return bad('Этот набор получают новые люди. Сначала назначьте другой');
        db.prepare('UPDATE users SET kit_id = ? WHERE kit_id = ?').run(defKit().id, k.id); db.prepare('DELETE FROM kit_lines WHERE kit_id = ?').run(k.id); db.prepare('DELETE FROM kits WHERE id = ?').run(k.id); return ok();
      }
      if (m[2] === '/lines' && M === 'POST') {
        const l = cleanLine(await h.readBody(req)); if (l.error) return bad(l.error);
        const pos = Number(db.prepare('SELECT MAX(pos) AS p FROM kit_lines WHERE kit_id = ?').get(k.id)?.p ?? -1) + 1;
        db.prepare('INSERT INTO kit_lines (kit_id, pos, name, out, via, proto, exit_id, exit_fail) VALUES (?, ?, ?, ?, ?, ?, ?, ?)').run(k.id, pos, l.name, l.out, l.via, l.proto, l.exit_id, l.exit_fail); return ok();
      }
      if (m[2] === '/order' && M === 'POST') {
        [].concat((await h.readBody(req)).ids || []).forEach((id, i) => db.prepare('UPDATE kit_lines SET pos = ? WHERE id = ? AND kit_id = ?').run(i, Number(id) || 0, k.id)); return ok({}, false);
      }
      if (m[2] === '/users' && M === 'POST') {
        const ids = new Set([].concat((await h.readBody(req)).ids || []).map(Number)), def = defKit().id;
        for (const u of users()) { const has = kitOf(u).id === k.id, want = ids.has(u.id);
          if (want && !has) db.prepare('UPDATE users SET kit_id = ? WHERE id = ?').run(k.id, u.id);
          else if (!want && has && k.id !== def) db.prepare('UPDATE users SET kit_id = ? WHERE id = ?').run(def, u.id) }
        return ok();
      }
    }
    if ((m = /^\/api\/lines\/(\d+)$/.exec(path))) {
      const old = db.prepare('SELECT * FROM kit_lines WHERE id = ?').get(Number(m[1])); if (!old) return bad('Нет такого подключения', 404);
      if (M === 'DELETE') { db.prepare('DELETE FROM kit_lines WHERE id = ?').run(old.id); return ok() }
      if (M === 'PATCH') {
        const b = await h.readBody(req), l = cleanLine(b, old); if (l.error) return bad(l.error);
        db.prepare('UPDATE kit_lines SET name = ?, out = ?, via = ?, proto = ?, enabled = ?, exit_id = ?, exit_fail = ? WHERE id = ?').run(l.name, l.out, l.via, l.proto, b.on !== undefined ? (b.on ? 1 : 0) : old.enabled, l.exit_id, l.exit_fail, old.id); return ok();
      }
    }
    return bad('Нет такого действия', 404);
  }

  return { kindsOn, userKinds, linkClients, exitGroups, userKeys, ensureLinks, render, links, linkList, onlineMap, http, api, state, kitOf, defKit, pickKit, nodeConfig, usable, wantsAwg, wantsLave, fwAddrs, bindServices, mirrors, subHost, announced, all: () => all().map((n) => ({ ...n, info: J(n.info, {}) })), joined };
}
