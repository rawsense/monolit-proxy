// Разбор и правка конфигов nginx при установке на сервер с сайтами.
// Ищем блоки server, которые слушают 443 по IPv4, и переводим их:
//   front — на внутренние сокеты (443 занимает Xray и отдаёт сайты обратно nginx, как в autoXRAY);
//   ip2   — на первый IP (Xray занимает второй IP:443).
// Остальное в файлах не трогаем: ни location, ни сертификаты. Исключение — домен VPN без своего сайта: он целиком
// наш, вместе с портом 80 (claimVpn80).
import { readFileSync, writeFileSync, readdirSync, statSync, realpathSync, existsSync } from 'node:fs';
import { join, basename } from 'node:path';

export const SOCK_H1 = '/dev/shm/monolit-h1.sock';
export const SOCK_H2 = '/dev/shm/monolit-h2.sock';
// Сюда Xray в режиме Reality отдаёт всех, кто пришёл не по VPN: TLS принимает сам nginx, со своим сертификатом
export const SOCK_TLS = '/dev/shm/monolit-tls.sock';

// Сайт домена VPN для Reality: тот же сайт, что за сокетами H1/H2, но TLS здесь завершает nginx.
// groups — [{ names: [домены], cert, key }]: у запасного домена сертификат свой, ему свой блок server
// http — имена, которым нужен и свой порт 80 с переадресацией на https (имена дополнительных адресов сервера:
// у домена сервера такой блок уже есть в сайте VPN)
export function realitySite(groups, { port, inc = '/etc/nginx/monolit.conf', http = [] }) {
  return '# monolit proxy: сайт домена VPN для входа Reality. Xray пропускает сюда всё, что не VPN; сертификат отдаёт nginx\n'
    + groups.map((g, i) => `server {
    listen unix:${SOCK_TLS} ssl http2 proxy_protocol${i ? '' : ' default_server'};
    server_name ${g.names.join(' ')};
    ssl_certificate ${g.cert};
    ssl_certificate_key ${g.key};
    ssl_protocols TLSv1.2 TLSv1.3;
    set_real_ip_from unix:;
    real_ip_header proxy_protocol;
    server_tokens off;
    access_log off;
    include ${inc};
    location / { proxy_pass http://127.0.0.1:${port}; proxy_set_header Host $host; proxy_set_header X-Real-IP $remote_addr; client_max_body_size 64k; }
}
`).join('') + (http.length ? `server {
    listen 80;
    server_name ${http.join(' ')};
    server_tokens off;
    access_log off;
    location / { return 301 https://$host$request_uri; }
}
` : '');
}
// Домены и сертификаты из настроек установки: основной домен и запасные («домен:сертификат:ключ,…»). Без сертификата — не берём
export function realityGroups(domain, cert, key, alt = '') {
  const out = [];
  const add = (d, c, k) => { if (!d || !c || !k) return; const g = out.find((x) => x.cert === c); if (g) { if (!g.names.includes(d)) g.names.push(d) } else out.push({ names: [d], cert: c, key: k }) };
  add(domain, cert, key);
  for (const [d, c, k] of String(alt).split(/[,;]/).map((x) => x.split(/[:|]/))) if (d !== domain && /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(d || '')) add(d, c, k);
  return out;
}

// Файлы, которые nginx реально читает для сайтов. install.sh передаёт точный список из «nginx -T» (MP_NGINX_FILES),
// иначе — conf.d/*.conf и sites-enabled
export function siteFiles(dir = '/etc/nginx') {
  const out = new Set();
  const listed = (process.env.MP_NGINX_FILES || '').split(/[\n:]/).map((f) => f.trim()).filter((f) => f && f.startsWith(dir + '/') && existsSync(f));
  if (listed.length) { for (const f of listed) try { out.add(realpathSync(f)) } catch {} return [...out] }
  for (const sub of ['conf.d', 'sites-enabled']) {
    const d = join(dir, sub); if (!existsSync(d)) continue;
    for (const f of readdirSync(d)) {
      const p = join(d, f);
      try { if (sub === 'conf.d' && !f.endsWith('.conf')) continue; if (!statSync(p).isFile()) continue; out.add(realpathSync(p)) } catch {}
    }
  }
  return [...out];
}

// Блоки server верхнего уровня файла: [{start, end, body}] (по фигурным скобкам, без учёта строк в кавычках с «{»).
// «server {» в комментарии (в nginx.conf Ubuntu так закомментирован раздел mail) и незакрытый блок — не блоки
function serverBlocks(text) {
  const out = [], re = /(^|[\s;}])server\s*\{/g; let m;
  while ((m = re.exec(text))) {
    const start = m.index + m[1].length, open = text.indexOf('{', start); let depth = 0, i = open;
    if (text.slice(text.lastIndexOf('\n', start - 1) + 1, start).includes('#')) { re.lastIndex = open + 1; continue }
    for (; i < text.length; i++) {
      const c = text[i];
      if (c === '#') { const nl = text.indexOf('\n', i); i = nl < 0 ? text.length : nl; continue }
      if (c === '{') depth++; else if (c === '}' && --depth === 0) break;
    }
    if (i >= text.length) break;
    out.push({ start, end: i + 1, body: text.slice(open + 1, i) });
    re.lastIndex = i + 1;
  }
  return out;
}

// директива с начала строки или после «;» / «{» (бывают конфиги в одну строку)
const LISTEN = /(^|[;{])([ \t]*)listen[ \t]+([^;]+);/gm;
const directive = (body, name) => body.match(new RegExp(`(?:^|[;{])\\s*${name}[ \\t]+([^;]+);`, 'm'))?.[1].trim();
// Адрес слушает 443 по IPv4 на всех адресах (443, *:443, 0.0.0.0:443) или на конкретном IPv4
const is443v4 = (addr) => /^(\*:|0\.0\.0\.0:|\d+\.\d+\.\d+\.\d+:)?443$/.test(addr);
const is443v6any = (addr) => addr === '[::]:443';

// Что есть: сайты на 443 с именами и сертификатами
export function scan(dir = '/etc/nginx') {
  const sites = [];
  for (const file of siteFiles(dir)) {
    if (isVpnSite(file)) continue;   // свой сайт домена VPN — не сайт пользователя
    const text = readFileSync(file, 'utf8');
    for (const b of serverBlocks(text)) {
      const listens = [...b.body.matchAll(LISTEN)].map((m) => m[3].trim().split(/\s+/));
      // 443 по IPv4 или уже наши сокеты (повторная установка «рядом с сайтами»)
      const l443 = listens.filter((p) => is443v4(p[0]) || p[0] === `unix:${SOCK_H1}`);
      if (!l443.length) continue;
      const names = (directive(b.body, 'server_name') || '').split(/\s+/)
        // только имена сайтов: без «_», пустых «""» и адресов вроде 203.0.113.5 или [2a12::2]
        .filter((n) => /^[A-Za-z0-9*][A-Za-z0-9.*-]*$/.test(n) && /[A-Za-z]/.test(n));
      const cert = directive(b.body, 'ssl_certificate')?.replace(/^["']|["']$/g, '');
      const key = directive(b.body, 'ssl_certificate_key')?.replace(/^["']|["']$/g, '');
      sites.push({ file, names, cert, key, quic: l443.some((p) => p.includes('quic')), addrs: l443.map((p) => p[0]) });
    }
  }
  return sites;
}

// Переписать listen 443 (IPv4) в блоках server. how(params) → новые строки listen (без отступа и «;»), или null — оставить
function rewrite(dir, how, match = is443v4) {
  const changed = [];
  for (const file of siteFiles(dir)) {
    const text = readFileSync(file, 'utf8'); let out = '', pos = 0, touched = false;
    for (const b of serverBlocks(text)) {
      const body = b.body.replace(LISTEN, (line, pre, ind, val) => {
        const p = val.trim().split(/\s+/);
        if (!match(p[0])) return line;
        const rep = how(p); if (!rep) return line;
        touched = true;
        return pre + rep.map((r) => `${ind}${r};`).join('\n');
      });
      const head = text.slice(b.start, text.indexOf('{', b.start) + 1);
      out += text.slice(pos, b.start) + head + body + '}';
      pos = b.end;
    }
    out += text.slice(pos);
    if (touched) { writeFileSync(file, out); changed.push(file) }
  }
  return changed;
}

// front: «listen 443 ssl http2 default_server» → два сокета с proxy_protocol (Xray передаёт адрес клиента).
// QUIC (443 quic/udp) убираем: UDP 443 займёт Hysteria2. [::]:443 тоже: Xray на 0.0.0.0 слушает и IPv6
export function toSockets(dir = '/etc/nginx') {
  return rewrite(dir, (p) => {
    if (p.includes('quic')) return [`# monolit: QUIC на 443 отдан Hysteria2 (было: listen ${p.join(' ')})`];
    if (p[0].startsWith('[')) return [`# monolit: IPv6 443 принимает Xray (было: listen ${p.join(' ')})`];
    const keep = p.slice(1).filter((x) => x === 'default_server');
    return [`listen unix:${SOCK_H1} proxy_protocol ${keep.join(' ')}`.trim(), `listen unix:${SOCK_H2} proxy_protocol http2 ${keep.join(' ')}`.trim()];
  }, (a) => is443v4(a) || is443v6any(a));
}

// ip2: «listen 443 ssl» → «listen <ip1>:443 ssl». QUIC — тоже на первый IP
export function toIp(dir = '/etc/nginx', ip1) {
  return rewrite(dir, (p) => {
    const port = p[0].split(':').pop();
    if (/^\d+\.\d+\.\d+\.\d+:/.test(p[0]) && !p[0].startsWith('0.0.0.0:')) return null;   // уже на конкретном адресе
    return [`listen ${ip1}:${port} ${p.slice(1).join(' ')}`.trim()];
  });
}

// В сокетах nginx реальный адрес клиента приходит через proxy_protocol: добавить разбор в сайты, где его нет
export function realIp(dir = '/etc/nginx') {
  const changed = [];
  for (const file of siteFiles(dir)) {
    let text = readFileSync(file, 'utf8'), touched = false;
    for (const b of serverBlocks(text).reverse()) {
      if (!b.body.includes(SOCK_H1) || /real_ip_header/.test(b.body)) continue;
      const at = text.indexOf('{', b.start) + 1;
      text = text.slice(0, at) + '\n    set_real_ip_from unix:;\n    real_ip_header proxy_protocol;' + text.slice(at);
      touched = true;
    }
    if (touched) { writeFileSync(file, text); changed.push(file) }
  }
  return changed;
}

// Вставить «include /etc/nginx/monolit.conf;» в блок server этого домена на 443 или сокете. Повтор ничего не меняет
export function includeIn(dir, domain, inc = '/etc/nginx/monolit.conf') {
  for (const file of siteFiles(dir)) {
    const text = readFileSync(file, 'utf8');
    for (const b of serverBlocks(text)) {
      if (!namesOf(b.body).includes(domain) || !/listen[ \t]+(unix:|[^;]*443)/.test(b.body)) continue;
      if (b.body.includes(inc)) return { file, changed: false };
      const at = text.indexOf('{', b.start) + 1;
      writeFileSync(file, text.slice(0, at) + `\n    include ${inc};` + text.slice(at));
      return { file, changed: true };
    }
  }
  return null;
}

// ---------- порт 80 домена VPN ----------
// Домен VPN без своего сайта на 443 целиком принадлежит monolit, вместе с портом 80: на 80 — выпуск сертификата и перевод
// на https, как у обычного сайта. Блоки server других установщиков с этим именем (заглушка для сертификата, старый перевод)
// спорили бы с нами за имя. Раньше мы им уступали, и на second осталась заглушка ручной установки, обрывавшая всё на 80
// (30.11.2026). Теперь имя убираем из их server_name, блок без других имён — целиком. Файл, в котором кроме таких блоков
// ничего нет, не правим, а отдаём в off: install.sh уносит его в бэкапы, как сайты autoXRAY. Вернёт всё uninstall.
const SERVER_NAME = /(^|[;{\s])([ \t]*)server_name[ \t]+([^;]+);/;
const LISTEN80 = /(?:^|[;{\s])listen[ \t]+(\S*:)?80[\s;]/;
// путь, по которому nginx читает файл: ссылка в sites-enabled (её и выключаем) или сам файл в conf.d
function loadedPath(dir, file) {
  const d = join(dir, 'sites-enabled');
  if (existsSync(d)) for (const e of readdirSync(d)) try { if (realpathSync(join(d, e)) === file) return join(d, e) } catch {}
  return file;
}
export function claim80(dir, names) {
  const edited = [], off = [];
  for (const file of siteFiles(dir)) {
    if (isVpnSite(file)) continue;
    const text = readFileSync(file, 'utf8'); let out = '', pos = 0, kept = 0, hit = false;
    for (const b of serverBlocks(text)) {
      const ns = namesOf(b.body).filter(Boolean);
      if (!ns.some((n) => names.includes(n))) { kept++; continue }
      hit = true;
      const rest = ns.filter((n) => !names.includes(n));
      out += text.slice(pos, b.start);
      if (rest.length) {
        kept++;
        out += text.slice(b.start, text.indexOf('{', b.start) + 1) + b.body.replace(SERVER_NAME, (m, pre, ind) => `${pre}${ind}server_name ${rest.join(' ')};`) + '}';
      }
      pos = b.end;
    }
    if (!hit) continue;
    out += text.slice(pos);
    if (!kept && !out.replace(/#[^\n]*/g, '').trim()) off.push(loadedPath(dir, file));
    else { writeFileSync(file, out); edited.push(file) }
  }
  return { edited, off };
}
// Папки, через которые certbot продлевает сертификаты этих доменов (способ webroot): файл проверки ищем и там,
// иначе сертификат, выпущенный до monolit, перестал бы продлеваться
export function acmeRoots(renewal, names) {
  const out = [];
  for (const n of names) {
    let t = ''; try { t = readFileSync(join(renewal, basename(n) + '.conf'), 'utf8') } catch { continue }
    for (const m of t.matchAll(/^[ \t]*webroot_path[ \t]*=[ \t]*(.+)$/gm)) out.push(...m[1].split(','));
    const map = t.split(/^\[\[webroot_map\]\][ \t]*$/m)[1]?.split(/^\[/m)[0] || '';
    for (const m of map.matchAll(/^[ \t]*[^=\s]+[ \t]*=[ \t]*(\S+)[ \t]*$/gm)) out.push(m[1]);
  }
  return [...new Set(out.map((p) => p.trim().replace(/,$/, '')).filter((p) => /^\/[\w./-]+$/.test(p)))];
}
// Блок порта 80: проверка сертификата по папкам по очереди, остальное — на https
export function site80(names, roots) {
  const [first, ...more] = roots;
  let t = `server {\n    listen 80;\n    server_name ${names.join(' ')};\n    server_tokens off;\n    access_log off;\n`;
  t += `    location ^~ /.well-known/acme-challenge/ { root ${first};${more.length ? ' try_files $uri @acme_1;' : ''} }\n`;
  more.forEach((r, i) => { t += `    location @acme_${i + 1} { root ${r};${i + 1 < more.length ? ` try_files $uri @acme_${i + 2};` : ''} }\n` });
  return t + '    location / { return 301 https://$host$request_uri; }\n}\n';
}
// Привести порт 80 доменов из сайта VPN (vpnFile) в порядок: свой блок заново, чужие блоки с этими именами — убрать.
// roots — свои папки проверки сертификата (до папок certbot), last — после них (acme.sh autoXRAY)
export function claimVpn80(dir, vpnFile, { roots = [], last = [], renewal = '/etc/letsencrypt/renewal' } = {}) {
  if (!existsSync(vpnFile)) return null;
  const text = readFileSync(vpnFile, 'utf8');
  const site = serverBlocks(text).find((b) => b.body.includes(`unix:${SOCK_H1}`));
  const names = site ? namesOf(site.body).filter(Boolean) : [];
  if (!names.length) return null;
  let out = '', pos = 0;
  for (const b of serverBlocks(text)) if (LISTEN80.test(b.body)) { out += text.slice(pos, b.start).replace(/\n+$/, '\n'); pos = b.end }
  out = (out + text.slice(pos)).replace(/\n*$/, '\n') + site80(names, [...new Set([...roots, ...acmeRoots(renewal, names), ...last])]);
  const r = claim80(dir, names);
  if (out !== text) writeFileSync(vpnFile, out);
  return { names, changed: out !== text || r.edited.length > 0 || r.off.length > 0, ...r };
}

// server_name и в многострочном, и в однострочном блоке («server { listen 80; server_name a.ru; … }»)
const namesOf = (body) => (body.match(/(?:^|[;{\s])server_name[ \t]+([^;]+);/)?.[1] || '').trim().split(/\s+/);

// ---------- смена способа из админки: вернуть сайты к обычному 443, потом перевести заново ----------
const OUR_REAL_IP = '\n    set_real_ip_from unix:;\n    real_ip_header proxy_protocol;';
function isVpnSite(f) { return /[\\/]monolit-(vpn|reality)\.conf$/.test(f) }   // свои сайты домена VPN: за Xray и для Reality
const reEsc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

// Переписать блоки server сайтов: fn(body) → новое тело
function eachBlock(dir, fn) {
  const changed = [];
  for (const file of siteFiles(dir)) {
    if (isVpnSite(file)) continue;   // сайт домена VPN пишется заново
    const text = readFileSync(file, 'utf8'); let out = '', pos = 0;
    for (const b of serverBlocks(text)) {
      const head = text.slice(b.start, text.indexOf('{', b.start) + 1);
      out += text.slice(pos, b.start) + head + fn(b.body) + '}';
      pos = b.end;
    }
    out += text.slice(pos);
    if (out !== text) { writeFileSync(file, out); changed.push(file) }
  }
  return changed;
}

// front → обычный 443: сокеты Xray обратно в «listen 443 ssl», закомментированные QUIC и IPv6 — назад, разбор PROXY — убрать
export function fromSockets(dir = '/etc/nginx') {
  const h1 = new RegExp(String.raw`(^|[;{])([ \t]*)listen[ \t]+unix:${reEsc(SOCK_H1)}[ \t]+proxy_protocol([^;]*);`, 'gm');
  const h2 = new RegExp(String.raw`\n?[ \t]*listen[ \t]+unix:${reEsc(SOCK_H2)}[^;]*;`, 'g');
  return eachBlock(dir, (body) => {
    if (!body.includes(SOCK_H1) && !body.includes('# monolit: ')) return body;
    const http2 = h2.test(body); h2.lastIndex = 0;
    return body
      .replace(h1, (m, pre, ind, rest) => `${pre}${ind}listen 443 ssl${http2 ? ' http2' : ''}${rest.includes('default_server') ? ' default_server' : ''};`)
      .replace(h2, '')
      .replace(/# monolit: (?:QUIC на 443 отдан Hysteria2|IPv6 443 принимает Xray) \(было: listen ([^)]+)\);?/g, 'listen $1;')
      .replace(OUR_REAL_IP, '');
  });
}

// ip2 → обычный 443: «listen <ip1>:443» → «listen 443»
export function fromIp(dir = '/etc/nginx', ip1) {
  if (!/^\d+\.\d+\.\d+\.\d+$/.test(ip1 || '')) return [];
  const re = new RegExp(String.raw`(^|[;{])([ \t]*)listen[ \t]+${reEsc(ip1)}:443\b`, 'gm');
  return eachBlock(dir, (body) => body.replace(re, '$1$2listen 443'));
}

// Админка и подписки только в сайтах доменов VPN: из остальных блоков убрать «include monolit.conf»
export function excludeFrom(dir, keep, inc = '/etc/nginx/monolit.conf') {
  const line = new RegExp(String.raw`\n?[ \t]*include[ \t]+${reEsc(inc)};`, 'g');
  return eachBlock(dir, (body) => body.includes(inc) && !namesOf(body).some((n) => keep.includes(n)) ? body.replace(line, '') : body);
}
