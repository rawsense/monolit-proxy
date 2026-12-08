// Связь с уже установленным Xray: читаем его конфиг, правим только своих клиентов (email mp-*),
// живые изменения — через API Xray (без перезапуска), постоянные — в config.json (переживут перезапуск)
import { execFile } from 'node:child_process';
import { readFileSync, writeFileSync, renameSync, copyFileSync, existsSync, mkdtempSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { getSetting, setSetting } from './db.mjs';
import { xrayApi } from './grpc.mjs';

export const EMAIL = id => `mp-${id}`;
export const MAIN_TAG = 'vsRAWtlsVISION';   // основной вход, как его называет установка (и autoXRAY); чужой вход Reality своим не считаем
// Переходный вход (мягкий переход на Reality): прежний Vision с сертификатом, но на внутреннем сокете. Reality отдаёт
// ему всех, кто пришёл не как клиент Reality: и посторонних, и приложения со старой подпиской
export const OLD_TAG = 'mp-vision-old', OLD_SOCK = '/dev/shm/monolit-old.sock';
// Маскировка Hysteria2: кто пришёл на UDP 443 не как клиент, получает по HTTP/3 тот же сайт, что и на TCP 443.
// Без неё Xray отвечал своей заглушкой «404 page not found» — готовая примета Hysteria2. Запрос приходит в админку
// мимо nginx, поэтому с пометкой /_h3 в начале пути: по ней админка не верит заголовку X-Real-IP (main.mjs)
export const H3_MARK = '/_h3';
// Вход XHTTP для мостов: внутри Reality основного входа, на внутреннем сокете. Мост ведёт людей по одному-двум
// долгим соединениям HTTP/2, а не по соединению на каждое, как Vision (по числу соединений Vision отличали от сайтов, 29.11.2026)
export const LINK_XH_TAG = 'mp-link-xh', LINK_XH_SOCK = '/dev/shm/monolit-link-xh.sock';
// XHTTP с шифрованием VLESS и Vision — второй вход рядом с обычным XHTTP, для чужих приложений. У обычного XHTTP размеры
// первых пакетов вложенного TLS видны сквозь внешнее шифрование; Vision их набивает, но поверх XHTTP работает только с
// шифрованием VLESS (проверено на ядрах 26.3, 26.6 и 26.10, 07.12.2026). Вход с шифрованием не принимает старые
// подписки без него, поэтому он отдельный: свой путь, продолжение пути обычного входа. Запросы обоих путей приходят
// одной дорогой (nginx, Reality), по входам их разводят ворота — снаружи всё тот же 443
export const ENC_TAG = 'mp-xh-enc', ENC_SOCK = '/dev/shm/monolit-xe.sock', ENC_FLOW = 'xtls-rprx-vision';
export const encPath = (p) => p + createHash('sha256').update('xhe:' + p).digest('hex').slice(0, 4);
// Ключи шифрования — одни на установку: dec — входам (этого сервера и нод), enc — людям в подписку
export function encKeys(db) {
  try { const k = JSON.parse(getSetting(db, 'xh_enc', '')); if (k?.dec && k?.enc) return k } catch {}
  const { publicKey, privateKey } = generateKeyPairSync('x25519');
  const k = { dec: 'mlkem768x25519plus.native.600s.' + privateKey.export({ format: 'jwk' }).d, enc: 'mlkem768x25519plus.native.0rtt.' + publicKey.export({ format: 'jwk' }).x };
  setSetting(db, 'xh_enc', JSON.stringify(k)); return k;
}
export const hyMasq = (port) => ({ type: 'proxy', url: `http://127.0.0.1:${port}${H3_MARK}`, rewriteHost: false });
// mp-N — люди, mpn-N — ноды (ходят сюда за людей, пришедших по мосту)
// mp-N-x<выход><d|b> — тот же человек на подключении с выходом через прокси (exits.mjs), mpn-N-x… — нода с такими людьми
// люди и их ключи на выходы (не ноды): их сверка по разнице может снять со входа
const PERSON = /^mp-\d+(-x\d+[db])?$/;
const isOurs = c => typeof c?.email === 'string' && /^mpn?-\d+(-x\d+[db])?$/.test(c.email);

export class Xray {
  constructor({ bin, config, api }) { Object.assign(this, { bin, config, api }); }

  read() { return JSON.parse(readFileSync(this.config, 'utf8')); }

  // API Xray по gRPC: одно соединение на всё время (grpc.mjs). Не ответил — прежний путь через `xray api`
  get g() { return this._g ||= xrayApi(this.api) }
  async viaApi(fast, slow) { try { return await fast() } catch (e) { if (this.api && !/not found|не найден/i.test(e.message)) this.apiErr = e.message; return slow() } }

  // Какие входы есть и как к ним подключаться. Без своего конфига — по файлу, разобранному один раз, пока файл не
  // сменился: detect зовут на каждый запрос подписки и по нескольку раз на человека, а это чтение и разбор всего
  // config.json, который растёт с числом людей (08.12.2026)
  detect(cfg) {
    if (cfg) return this.detectIn(cfg);
    let k = '';
    try { const st = statSync(this.config); k = st.mtimeMs + ':' + st.size + ':' + st.ino } catch {}
    if (!k || this._dk !== k) { this._dv = this.detectIn(this.read()); this._dk = k }
    return structuredClone(this._dv);
  }
  detectIn(cfg) {
    const out = { vision: null, hy2: null, xhttp: null, api: !!cfg.api?.listen || !!cfg.api?.tag, stats: !!cfg.stats };
    out.visionOld = (cfg.inbounds || []).some(i => i.tag === OLD_TAG);   // идёт мягкий переход на Reality
    for (const i of cfg.inbounds || []) {
      if (i.tag === OLD_TAG) continue;   // переходный вход — не «основной вход Vision»
      if (i.tag === ENC_TAG) { out.xhEnc = { tag: i.tag, listen: i.listen, path: (i.streamSettings?.xhttpSettings?.path || '').replace(/^\//, '') }; continue }
      if (i.tag === LINK_XH_TAG) { out.linkXh = { tag: i.tag, listen: i.listen, path: (i.streamSettings?.xhttpSettings?.path || '').replace(/^\//, '') }; continue }
      const ss = i.streamSettings || {};
      // основной вход: Vision с сертификатом в самом Xray или Reality (тогда сертификат отдаёт nginx) — для людей это одно подключение
      if (i.protocol === 'vless' && (ss.network === 'raw' || ss.network === 'tcp' || !ss.network) && (ss.security === 'tls' || (ss.security === 'reality' && i.tag === MAIN_TAG)) && !out.vision)
        out.vision = { tag: i.tag, port: i.port, listen: i.listen || '0.0.0.0', reality: ss.security === 'reality' };
      else if (i.protocol === 'vless' && ss.network === 'xhttp' && !out.xhttp)
        out.xhttp = { tag: i.tag, port: i.port, listen: i.listen, path: (ss.xhttpSettings?.path || '').replace(/^\//, '') };
      else if (i.protocol === 'hysteria' && !out.hy2)
        out.hy2 = { tag: i.tag, port: i.port, listen: i.listen || '0.0.0.0' };
    }
    return out;
  }

  // Клиенты одного пользователя для каждого входа
  static clientsFor(u, kind) {
    const email = u.email || EMAIL(u.id);
    if (kind === 'vision') return { id: u.uuid, flow: 'xtls-rprx-vision', email, level: 0 };
    if (kind === 'xhttp') return { id: u.uuid, email, level: 0 };
    if (kind === 'xhEnc') return { id: u.uuid, flow: ENC_FLOW, email, level: 0 };
    if (kind === 'hy2') return { auth: u.hy2, email, level: 0 };
  }

  // Человек и его ключи на выходы (userKeys задаёт nodes.mjs)
  withKeys(users) { return users.flatMap(u => [u, ...(this.userKeys ? this.userKeys(u) : [])]) }
  // Почты ключей на выходы, которые у человека могли остаться от прежних настроек
  staleKeys(u, keep = this.userKeys ? this.userKeys(u) : []) {
    const want = new Set(keep.map(x => x.email));
    return (this.allKeys ? this.allKeys() : []).map(k => `${EMAIL(u.id)}-${k}`).filter(e => !want.has(e));
  }

  // Записать в config.json список активных пользователей (чужих клиентов не трогаем)
  fillUsers(cfg, users, kinds = ['vision', 'hy2', 'xhttp']) {
    const d = this.detect(cfg);
    for (const k of kinds) {
      const tag = d[k]?.tag; if (!tag) continue;
      const ib = cfg.inbounds.find(i => i.tag === tag);
      ib.settings ||= {}; ib.settings.clients ||= [];
      // человек только на входах из своего набора (userKinds задаёт nodes.mjs)
      const on = users.filter(u => !this.userKinds || this.userKinds(u).includes(k));
      ib.settings.clients = ib.settings.clients.filter(c => !isOurs(c)).concat(this.withKeys(on).map(u => Xray.clientsFor(u, k)), k === 'vision' && this.linkClients ? this.linkClients() : []);
      // переходный вход принимает тех же людей и те же ноды, что основной
      const old = k === 'vision' && cfg.inbounds.find(i => i.tag === OLD_TAG);
      if (old) { old.settings ||= {}; old.settings.clients = structuredClone(ib.settings.clients) }
    }
    const lx = (cfg.inbounds || []).find(i => i.tag === LINK_XH_TAG);
    if (lx && this.linkClients) { lx.settings ||= {}; lx.settings.clients = (lx.settings.clients || []).filter(c => !isOurs(c)).concat(this.linkClients().map(({ flow, ...c }) => c)) }
    // вход с шифрованием принимает тех же людей, что обычный XHTTP
    const xe = (cfg.inbounds || []).find(i => i.tag === ENC_TAG), xh = d.xhttp && cfg.inbounds.find(i => i.tag === d.xhttp.tag);
    if (xe) { xe.settings ||= {}; xe.settings.clients = (xh?.settings?.clients || []).filter(isOurs).map(c => ({ ...c, flow: ENC_FLOW })) }
    return this.extra ? this.extra(cfg) : cfg;   // выходы через прокси (exits.mjs)
  }

  // Возвращает правила выходов до и после: если поменялись, их нужно передать живому Xray (liveRules)
  writeUsers(users, kinds) {
    const old = this.read(), was = Xray.exitRules(old);
    const cfg = this.fillUsers(old, users, kinds);
    const bak = this.config + '.monolit-original';
    if (!existsSync(bak)) copyFileSync(this.config, bak);
    const tmp = this.config + '.monolit-tmp';
    writeFileSync(tmp, JSON.stringify(cfg, null, 2));
    renameSync(tmp, this.config);
    return { was, now: Xray.exitRules(cfg) };
  }
  static exitRules(cfg) { return (cfg.routing?.rules || []).filter(r => String(r.ruleTag || '').startsWith('mp-x')) }

  // Заменить правила выходов в работающем Xray без перезапуска: старые снять по ruleTag, новые дописать в конец
  async liveRules(was, next) {
    if (JSON.stringify(was) === JSON.stringify(next)) return false;
    if (was.length) await this.run(['api', 'rmrules', `--server=${this.api}`, ...was.map(r => r.ruleTag)]);
    if (!next.length) return true;
    const dir = mkdtempSync(join(tmpdir(), 'mp-'));
    try { const f = join(dir, 'r.json'); writeFileSync(f, JSON.stringify({ routing: { rules: next } })); await this.run(['api', 'adrules', `--server=${this.api}`, '-append', f]) }
    finally { rmSync(dir, { recursive: true, force: true }) }
    return true;
  }

  // Включить API и статистику по пользователям. Возвращает true, если конфиг поменялся (нужен перезапуск Xray)
  ensureApi(listen = '127.0.0.1:10085') {
    const cfg = this.read(); let changed = false;
    // RoutingService — чтобы правила выходов менялись в работающем Xray, без перезапуска (liveRules)
    const services = ['HandlerService', 'StatsService', 'RoutingService'];
    if (!cfg.api || cfg.api.listen !== listen || services.some(s => !(cfg.api.services || []).includes(s))) { cfg.api = { tag: cfg.api?.tag || 'monolit-api', listen, services }; changed = true; }
    if (!cfg.stats) { cfg.stats = {}; changed = true; }
    cfg.policy ||= {}; cfg.policy.levels ||= {}; const l0 = cfg.policy.levels['0'] ||= {};
    if (!l0.statsUserUplink || !l0.statsUserDownlink) { l0.statsUserUplink = true; l0.statsUserDownlink = true; changed = true; }
    if (!l0.statsUserOnline) { l0.statsUserOnline = true; changed = true; }   // кто онлайн и с каких IP
    if (changed) {
      const bak = this.config + '.monolit-original';
      if (!existsSync(bak)) copyFileSync(this.config, bak);
      writeFileSync(this.config, JSON.stringify(cfg, null, 2));
    }
    return changed;
  }

  run(args, timeout = 8000) {
    return new Promise((res, rej) => execFile(this.bin, args, { timeout }, (e, so, se) => e ? rej(new Error((se || so || e.message).trim())) : res(so)));
  }

  async addUser(u, kinds) {
    const d = this.detect(), dir = mkdtempSync(join(tmpdir(), 'mp-'));
    try {
      // Xray требует у входа порт, даже когда добавляем только пользователя
      const inbounds = kinds.filter(k => d[k]).map(k => ({ tag: d[k].tag, port: d[k].port, listen: d[k].listen, protocol: k === 'hy2' ? 'hysteria' : 'vless', settings: { clients: this.withKeys([u]).map(x => Xray.clientsFor(x, k)), ...(k === 'hy2' ? { version: 2 } : { decryption: 'none' }) } }));
      if (kinds.includes('xhttp') && d.xhttp && d.xhEnc) inbounds.push({ tag: d.xhEnc.tag, port: d.xhttp.port, listen: d.xhEnc.listen, protocol: 'vless', settings: { clients: this.withKeys([u]).map(x => Xray.clientsFor(x, 'xhEnc')), decryption: 'none' } });
      if (!inbounds.length) return '';   // в наборах нет входов этого сервера
      const f = join(dir, 'u.json'); writeFileSync(f, JSON.stringify({ inbounds }));
      const so = await this.run(['api', 'adu', `--server=${this.api}`, f]);
      // код возврата всегда 0: смотрим текст. «уже есть» — не ошибка
      const added = Number((/Added (\d+) user/.exec(so) || [])[1] || 0);
      if (added < inbounds.length && !/already exists/i.test(so)) throw new Error(so.trim().split('\n').filter(l => !/^processing/.test(l)).join(' '));
      return so;
    } finally { rmSync(dir, { recursive: true, force: true }); }
  }

  // Один клиент на входе, не человек (нода): тем же способом, что и людей
  async addClient(kind, client) {
    const d = this.detect()[kind]; if (!d) return '';
    const dir = mkdtempSync(join(tmpdir(), 'mp-'));
    try {
      const f = join(dir, 'u.json');
      writeFileSync(f, JSON.stringify({ inbounds: [{ tag: d.tag, port: d.port, listen: d.listen, protocol: kind === 'hy2' ? 'hysteria' : 'vless', settings: { clients: [client], ...(kind === 'hy2' ? { version: 2 } : { decryption: 'none' }) } }] }));
      return await this.run(['api', 'adu', `--server=${this.api}`, f]);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  }
  async removeClient(kind, email) { const d = this.detect()[kind]; return d ? this.rmu(d.tag, [email]) : ''; }
  // снять почты со входа: по gRPC по одной (нет такой — не ошибка), без API — одним вызовом `xray api rmu`
  rmu(tag, emails) {
    return this.viaApi(async () => { for (const e of emails) await this.g.removeUser(tag, e).catch((x) => { if (!/not found|не найден/i.test(x.message)) throw x }); return '' },
      () => this.run(['api', 'rmu', `--server=${this.api}`, `-tag=${tag}`, ...emails]));
  }
  // почты людей на входе (для сверки по разнице); null — API не умеет или входа нет
  async inboundEmails(tag) { try { return new Set(await this.g.inboundEmails(tag)) } catch { return null } }

  // keep — ключи на выходы, которые человеку ещё нужны: тогда снимаются только лишние, сам человек остаётся
  async removeUser(id, kinds, keep) {
    const d = this.detect(), out = [], emails = [...(keep ? [] : [EMAIL(id)]), ...this.staleKeys({ id }, keep || [])];
    if (!emails.length) return '';
    for (const k of kinds) if (d[k]) out.push(await this.rmu(d[k].tag, emails).catch(e => e.message));
    if (kinds.includes('xhttp') && d.xhEnc) out.push(await this.rmu(ENC_TAG, emails).catch(e => e.message));
    // человека сняли — он не должен остаться в переходном входе до ближайшего перезапуска
    if (kinds.includes('vision') && d.visionOld) out.push(await this.rmu(OLD_TAG, emails).catch(e => e.message));
    return out.join('\n');
  }

  // Полная сверка по разнице: у Xray спрашиваем, кто сейчас на каждом входе, добавляем недостающих и снимаем лишних.
  // Раньше полная сверка добавляла каждого заново и снимала все варианты лишнего — по процессу `xray api` на шаг,
  // сотни процессов на проход (08.12.2026). null — API не отдаёт список людей входа: сверять по-старому
  async reconcile(active, kinds = ['vision', 'hy2', 'xhttp']) {
    const d = this.detect(), tags = kinds.filter(k => d[k]).map(k => [k, d[k].tag]);
    if (kinds.includes('xhttp') && d.xhttp && d.xhEnc) tags.push(['xhEnc', ENC_TAG]);
    if (kinds.includes('vision') && d.vision && d.visionOld) tags.push(['visionOld', OLD_TAG]);
    const have = {}, want = {};
    for (const [k, tag] of tags) { const s = await this.inboundEmails(tag); if (!s) return null; have[k] = s; want[k] = new Set() }
    const base = (k) => k === 'xhEnc' ? 'xhttp' : k === 'visionOld' ? 'vision' : k;
    let added = 0, removed = 0;
    for (const u of active) {
      const mine = this.userKinds ? this.userKinds(u) : ['vision', 'hy2', 'xhttp'], emails = this.withKeys([u]).map(x => x.email || EMAIL(x.id)), miss = new Set();
      for (const [k] of tags) if (mine.includes(base(k))) for (const e of emails) {
        want[k].add(e);
        if (!have[k].has(e) && k !== 'visionOld') miss.add(base(k));   // переходный вход получает людей из конфига
      }
      if (miss.size) { await this.addUser(u, [...miss]).catch(() => {}); added++ }
    }
    for (const [k, tag] of tags) {
      const extra = [...have[k]].filter(e => PERSON.test(e) && !want[k].has(e));
      if (extra.length) { await this.rmu(tag, extra).catch(() => {}); removed += extra.length }
    }
    return { added, removed };
  }

  // Трафик с прошлого опроса: { id: { up, down } }
  async takeTraffic() {
    const stats = await this.viaApi(() => this.g.query('user>>>mp-', true),
      async () => JSON.parse(await this.run(['api', 'statsquery', `--server=${this.api}`, '-pattern', 'user>>>mp-', '-reset']) || '{}').stat || []);
    const res = {};
    for (const s of stats) {
      const m = /^user>>>mp-(\d+)(?:-x\d+[db])?>>>traffic>>>(uplink|downlink)$/.exec(s.name); if (!m) continue;
      const r = res[m[1]] ||= { up: 0, down: 0 };
      r[m[2] === 'uplink' ? 'up' : 'down'] += Number(s.value || 0);
    }
    return res;
  }

  // Кто сейчас онлайн: { id: { ip: unix-время последней активности } }. Нужен statsUserOnline в policy (ensureApi)
  async online() {
    const res = {};
    // по gRPC: один список и по запросу на человека в одном соединении. Без API — прежний путь, процесс на человека
    let grpc = true, all;
    try { all = await this.g.onlineUsers() } catch { grpc = false; try { all = JSON.parse(await this.run(['api', 'statsgetallonlineusers', `--server=${this.api}`]) || '{}').users || []; } catch { return res; } }
    for (const name of all) {
      const m = /^user>>>(mp-(\d+)(?:-x\d+[db])?)>>>online$/.exec(name); if (!m) continue;
      const ips = res[m[2]] ||= {};
      try {
        const got = grpc ? await this.g.onlineIps(name) : JSON.parse(await this.run(['api', 'statsonlineiplist', `--server=${this.api}`, '-email', m[1]]) || '{}').ips || {};
        for (const [ip, t] of Object.entries(got)) ips[ip] = Math.max(ips[ip] || 0, t);
      } catch {}
    }
    return res;
  }

  async apiAlive() { try { await this.viaApi(() => this.g.sys(), () => this.run(['api', 'statssys', `--server=${this.api}`], 4000)); return true; } catch { return false; } }

  // Проверка клиентского конфига самим Xray
  async test(cfgObj) {
    const dir = mkdtempSync(join(tmpdir(), 'mp-'));
    try {
      const f = join(dir, 'c.json'); writeFileSync(f, JSON.stringify(cfgObj));
      await this.run(['run', '-test', '-c', f], 15000); return '';
    } catch (e) { return e.message.split('\n').slice(-3).join(' '); }
    finally { rmSync(dir, { recursive: true, force: true }); }
  }
}
