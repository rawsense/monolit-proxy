// Lave v1 — замороженное описание формы, генератор форм из зерна (ключа) и точная модель того, что делает движок.
// Файл самодостаточный: он же ляжет в админку как фабрика форм.
//
// Пакет на проводе:  [шапка H][мета 3 байта, скрыта][вставка P1 с фактурой][пакет WireGuard, первые 16 байт скрыты][добивка P2, шум]
//   шапка  — поля формы открытым текстом; первое поле всегда постоянные байты формы (по ним сервер узнаёт форму)
//   мета   — длины вставки и добивки; скрыта ключом формы, как и начало пакета WireGuard (образец — последние 16 байт пакета)
//   вставка — добивка рукопожатия, стоит перед пакетом WireGuard и несёт фактуру формы
//   пустышка — шапка и тело с фактурой формы; приёмник отбрасывает её как пакет, не прошедший разбор
//
// Форма (JSON, всё значениями, ничего не выводится на лету):
//   v: 1, id, cap: потолок размера пакета (1420), key: 32 байта hex — ключ скрытия
//   hdr: [поле…]   const {v: байты от сервера, u: байты от клиента} | zero {n} | ctr {w, le, step, start, startUp}
//                  | ts {w, le, rate, start} | flag {vals, skew} | len {le, bias} | mask {base, bits}
//   hs:  before/after — пустышек клиента до и после запроса, server — пустышек сервера перед ответом,
//        junk: [от, до], big: доля крупных пустышек, bigRange, initPad/respPad — добивка запроса и ответа, padJit — её разброс
//   size: {up, down} — политика размеров стороны: natural | steps {steps[]} | block {block, off} | jitter {jit}
//                      | modes {modes[{c, s}], keep, below} | cell {cell}
//   top:   {from, p} — пакет от from байт с вероятностью p добивается до потолка
//   small: {up, down: {rate, sizes[]}} — мелкие пустышки после пакета данных
//   open:  {n, sizes[]} — первые n пакетов потока добиваются до ближайшего размера из списка
//   tex:   фактура тела пустышек: noise | alpha {abc[]} — байты из своего набора | tlv {types[], maxL} — записи «тип, длина, данные»
//          | sparse {zeros} — шум с провалами нулей;  hs.hello — размер первой пустышки клиента (0 — нет)
//   hs.rounds: [[размер от клиента, размер от сервера]…] — обмен пустышками по кругам перед рукопожатием (сервер отвечает на каждую)
import crypto from 'node:crypto';

export const CAP = 1420, MTU = 1360, WG_INIT = 148, WG_RESP = 92, WG_DATA = 33, META = 3;   // 33: устройство AmneziaWG настроено добавлять к содержимому ровно байт вместо добивки до 16
export function prng(seed) {   // mulberry32
  let a = seed >>> 0;
  const f = () => { a = (a + 0x6d2b79f5) >>> 0; let t = a; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296 };
  f.int = (lo, hi) => lo + Math.floor(f() * (hi - lo + 1));
  f.pick = (arr) => arr[Math.floor(f() * arr.length)];
  f.norm = () => Math.sqrt(-2 * Math.log(1 - f())) * Math.cos(2 * Math.PI * f());
  return f;
}
export const hdrLen = (form) => form.hdr.reduce((s, f) => s + (f.k === 'const' ? f.v.length : f.k === 'zero' ? f.n : f.k === 'ctr' || f.k === 'ts' ? f.w : f.k === 'len' ? 2 : 1), 0);

export function randomForm(seed) {
  const r = prng(seed), bytes = (n, small) => Array.from({ length: n }, () => small && r() < 0.5 ? r.int(0, 15) : r.int(0, 255));
  const field = () => {
    const k = r.pick(['const', 'const', 'zero', 'ctr', 'ctr', 'ts', 'flag', 'flag', 'len', 'mask']);
    if (k === 'const') { const v = bytes(r.int(1, 6), true); return { k, v, u: v.slice() } }
    if (k === 'zero') return { k, n: r.int(1, 3) };
    if (k === 'ctr') { const start = r.int(0, 1e6); return { k, w: r.pick([1, 2, 2, 4, 4]), le: r() < 0.5, step: r.pick([1, 1, 1, 2, 4]), start, startUp: start } }
    if (k === 'ts') return { k, w: r.pick([2, 4, 4]), le: r() < 0.5, rate: r.pick([1000, 8000, 48000, 90000, 100]), start: r.int(0, 2 ** 30) };
    if (k === 'flag') return { k, vals: bytes(r.int(2, 6), true), skew: 0.4 + r() * 0.55 };
    if (k === 'len') return { k, le: r() < 0.5, bias: r.int(0, 40) };
    return { k, base: r.int(0, 255), bits: r.int(1, 6) };
  };
  const v = bytes(r.int(2, 5)), shared = r() < 0.5, dirBit = r() < 0.4;
  const u = !shared ? bytes(v.length) : dirBit ? v.map((x, i) => i === 0 ? x ^ (1 << r.int(0, 7)) : x) : v.slice();
  if (u.every((x, i) => x === v[i]) && !shared) u[0] ^= 1;
  const hdr = [{ k: 'const', v, u }, ...Array.from({ length: r.pick([2, 3, 3, 4, 5, 6, 7]) }, field)];
  while (hdrLen({ hdr }) > 26) hdr.pop();
  if (!shared) for (const f of hdr.slice(1)) { if (f.k === 'ctr') f.startUp = r.int(0, 1e6); if (f.k === 'const') f.u = bytes(f.v.length) }
  const sizeOf = () => {
    // политики jitter (случайная добавка к размеру) в генераторе нет: это привычка AmneziaWG, по ней форму находит детектор AmneziaWG
    const pol = r.pick(['natural', 'natural', 'natural', 'steps', 'block', 'modes', 'cell']);
    if (pol === 'steps') { const ratio = 1.06 + r() * 0.2, steps = []; for (let x = 40 + r() * 60; x < CAP; x *= ratio * (0.97 + r() * 0.06)) steps.push(Math.round(x)); return { pol, steps } }
    if (pol === 'block') return { pol, block: r.pick([4, 8, 16, 32, 64]), off: r.int(0, 63) };
    if (pol === 'modes') return { pol, modes: Array.from({ length: r.int(1, 4) }, () => ({ c: Math.round(60 + r() * 400), s: +(0.03 + r() * 0.2).toFixed(3) })), keep: +(0.3 + r() * 0.6).toFixed(3), below: 520 };
    if (pol === 'cell') return { pol, cell: r.int(90, 260) };
    if (pol === 'jitter') return { pol, jit: r.pick([3, 8, 16, 40, 100]) };
    return { pol };
  };
  const texOf = () => {
    const style = r.pick(['noise', 'alpha', 'alpha', 'tlv', 'text', 'sparse']);
    if (style === 'alpha') { const all = Array.from({ length: 256 }, (_, i) => i); for (let i = 255; i > 0; i--) { const j = r.int(0, i);[all[i], all[j]] = [all[j], all[i]] } return { style, abc: all.slice(0, r.int(8, 200)) } }
    if (style === 'text') return { style: 'alpha', abc: [...Buffer.from('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789' + r.pick(['+/', '-_', '.:', ',;']))] };
    if (style === 'tlv') return { style, types: bytes(r.int(3, 10)), maxL: r.int(4, 28) };
    if (style === 'sparse') return { style, zeros: +(0.2 + r() * 0.6).toFixed(3) };
    return { style };
  };
  const down = sizeOf(), up = r() < 0.4 ? down : sizeOf();
  const sm = () => r() < 0.8 ? { rate: +(r() * r() * 0.6).toFixed(3), sizes: Array.from({ length: r.int(1, 3) }, () => r.int(14, 48)) } : null;
  return {
    v: 1, id: seed >>> 0, cap: CAP, key: crypto.createHash('sha256').update('lave-form-key:' + (seed >>> 0)).digest('hex'), hdr,
    tex: texOf(),
    // пустышек клиента вокруг запроса (before, after) и кругов (rounds) генератор не делает: первое — привычка AmneziaWG,
    // второе заставляет сервер отвечать до проверки ключа. Движок их по-прежнему понимает.
    hs: { rounds: [], hello: r() < 0.3 ? r.int(1, 60) : 0, before: 0, after: 0, server: r.pick([0, 0, 0, 1, 2]), junk: [30, 110], big: +(r() * 0.4).toFixed(3), bigRange: [200, 1000], initPad: r.int(0, r.pick([20, 90, 400, 900])), respPad: r.int(0, r.pick([20, 90, 400, 900])), padJit: 24 },
    size: { up, down },
    top: r() < 0.5 ? { from: r.int(150, 1300), p: +(0.3 + r() * 0.7).toFixed(3) } : null,
    small: r() < 0.5 ? { up: sm(), down: sm() } : null,
    open: r() < 0.5 ? { n: r.int(3, 10), sizes: Array.from({ length: r.int(1, 2) }, () => r.int(60, 1400)).sort((a, b) => a - b) } : null,
  };
}

// Размер пакета на проводе — то же правило в движке (lave/codec.go). raw = H + META + длина пакета WireGuard.
export function targetLen(form, up, raw, kind, seen, rr) {
  const cap = form.cap; if (raw >= cap) return raw;
  let x = raw;
  if (kind === 'data') {
    const s = up ? form.size.up : form.size.down;
    if (s.pol === 'steps') x = s.steps.find((v) => v >= raw) ?? cap;
    else if (s.pol === 'block') x = Math.ceil((raw - s.off % s.block) / s.block) * s.block + s.off % s.block;
    else if (s.pol === 'cell') x = raw <= s.cell ? s.cell : raw;
    else if (s.pol === 'jitter') x = raw + rr.int(0, s.jit);
    else if (s.pol === 'modes' && raw <= s.below && rr() >= s.keep) { const m = rr.pick(s.modes), tgt = Math.round(m.c * Math.exp(rr.norm() * m.s)); if (tgt > raw) x = tgt }
    if (x > cap) x = raw;
  }
  if (form.open && seen < form.open.n) x = form.open.sizes.find((v) => v >= x && v <= cap) ?? x;
  else if (kind === 'data' && form.top && x >= form.top.from && rr() < form.top.p) x = cap;
  return x;
}

const putN = (b, o, w, x, le) => { for (let i = 0; i < w; i++) b[o + (le ? i : w - 1 - i)] = Math.floor(x / 2 ** (8 * i)) & 255 };
// Фактура: заполняет b «под форму». src — источник случайных байт той же длины.
export function texture(tex, src) {
  const b = Buffer.from(src), n = b.length;
  if (tex.style === 'alpha') { for (let i = 0; i < n; i++) b[i] = tex.abc[b[i] % tex.abc.length] }
  else if (tex.style === 'tlv') { let o = 0; while (o + 2 < n) { const l = 1 + (b[o + 1] % tex.maxL); b[o] = tex.types[b[o] % tex.types.length]; b[o + 1] = l; o += 2 + l } }
  else if (tex.style === 'sparse') { let o = 0; while (o < n) { const run = 1 + (b[o] % 12); if (b[o] < tex.zeros * 256) b.fill(0, o, Math.min(n, o + run)); o += run } }
  return b;
}
export function makeHeader(form, up, n, t, outer, rr) {
  const b = Buffer.alloc(hdrLen(form)); let o = 0;
  for (const f of form.hdr) {
    if (f.k === 'const') { Buffer.from(up ? f.u : f.v).copy(b, o); o += f.v.length }
    else if (f.k === 'zero') o += f.n;
    else if (f.k === 'ctr') { putN(b, o, f.w, (up ? f.startUp : f.start) + n * f.step, f.le); o += f.w }
    else if (f.k === 'ts') { putN(b, o, f.w, f.start + Math.floor(t * f.rate), f.le); o += f.w }
    else if (f.k === 'flag') b[o++] = rr() < f.skew ? f.vals[0] : rr.pick(f.vals);
    else if (f.k === 'len') { putN(b, o, 2, Math.max(0, outer - f.bias), f.le); o += 2 }
    else { const m = (1 << f.bits) - 1; b[o++] = (f.base & ~m) | (rr.int(0, 255) & m) }
  }
  return b;
}

// Модель потока. inner: [{t, up, len}] от нуля. Возвращает { pk: [{t, up, len, d: первые 48 байт}], innerBytes, outerBytes }
export function simulate(form, inner, seed) {
  const rr = prng(seed ?? crypto.randomBytes(4).readUInt32LE(0)), H = hdrLen(form), out = [], cnt = [0, 0]; let outerBytes = 0, innerBytes = 0;
  const push = (t, up, len, dum) => { const h = makeHeader(form, up, cnt[up ? 1 : 0]++, t, len, rr).subarray(0, len), body = crypto.randomBytes(Math.max(0, Math.min(48, len) - h.length)); out.push({ t, up, len, d: Buffer.concat([h, dum ? texture(form.tex, body) : body]) }); outerBytes += len };
  const send = (t, up, wg, kind, pre = 0) => { const len = targetLen(form, up, H + META + pre + wg, kind, out.length, rr), h = makeHeader(form, up, cnt[up ? 1 : 0]++, t, len, rr), rest = Math.max(0, Math.min(48, len) - h.length - META), p = Math.min(pre, rest); out.push({ t, up, len, d: Buffer.concat([h, crypto.randomBytes(META), texture(form.tex, crypto.randomBytes(p)), crypto.randomBytes(rest - p)]).subarray(0, Math.min(48, len)) }); outerBytes += len };
  const dummy = (t, up, size) => push(t, up, Math.max(1, Math.min(size, form.cap)), true);
  const hs = form.hs, rtt = 0.008 + rr() * 0.14, gap = () => 0.0002 + rr() * 0.0018;
  const junk = () => hs.junk[0] + rr.int(0, hs.junk[1] - hs.junk[0]) + (rr() < hs.big ? rr.int(hs.bigRange[0], hs.bigRange[1]) : 0);
  const handshake = (t) => {
    let tt = t;
    if (hs.hello) { dummy(tt, true, hs.hello); tt += gap() }
    for (let i = 0; i < hs.before; i++) { dummy(tt, true, junk()); tt += gap() }
    send(tt, true, WG_INIT, 'hs', Math.min(hs.initPad + rr.int(0, hs.padJit), form.cap - H - META - WG_INIT)); tt += gap();
    for (let i = 0; i < hs.after; i++) { dummy(tt, true, junk()); tt += gap() }
    tt = Math.max(tt, t + rtt * (0.95 + rr() * 0.1));
    for (let i = 0; i < hs.server; i++) { dummy(tt, false, junk()); tt += gap() }
    send(tt, false, WG_RESP, 'hs', Math.min(hs.respPad + rr.int(0, hs.padJit), form.cap - H - META - WG_RESP));
    return tt + rtt / 2 + 0.001;
  };
  const smalls = (t, up) => {
    if (!form.small) return;
    for (const v of [false, true]) { const m = v ? form.small.up : form.small.down; if (m) for (let i = 0; i < 6 && rr() < m.rate / (1 + m.rate) * (v === up ? 1 : 0.5) * 1.33; i++) dummy(t + (v === up ? 0.0003 + rr() * 0.002 : rtt / 2 * (0.9 + rr() * 0.2)), v, rr.pick(m.sizes)) }
  };
  let tp = 0; for (const [a, b] of hs.rounds) { dummy(tp, true, a); tp += rtt * (0.95 + rr() * 0.1); dummy(tp, false, b); tp += rtt / 2 + gap() }
  const t0 = handshake(tp); let rekey = 120, lastUp = t0;
  for (const p of inner) {
    const t = p.t + t0;
    while (t - lastUp > 25) { lastUp += 25; send(lastUp, true, WG_DATA, 'data') }
    if (t > rekey) { handshake(t - 0.01); rekey = t + 120 }
    send(t, p.up, WG_DATA + Math.min(p.len, MTU), 'data'); innerBytes += p.len; if (p.up) lastUp = t;
    smalls(t, p.up);
  }
  return { pk: out.sort((a, b) => a.t - b.t), innerBytes, outerBytes };
}
