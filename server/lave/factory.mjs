// Фабрика запаса Lave: из ключа человека делает запас взаимно непохожих форм. Без противника и без тяжёлых расчётов:
// прокрутка образцов трафика через модель формы и сравнение коротких «портретов» форм.
//
//   import { makeStock } from './factory.mjs'
//   const stock = makeStock(ключ, { size: 16, taken: занятыеНачалаПакетов })   → { v: 1, forms: […], dist: [[…]] }
//   node factory.mjs ключ [размер] [--taken hex,hex] [--candidates N]            → запас в stdout
//
// Правила отбора кандидата: лишний объём к AmneziaWG не больше maxOver (5%), лишних пакетов не больше maxPackets (15%):
// пустышки стоят не только байт, но и скорости — каждая лишняя отправка это системный вызов.
import fs from 'node:fs';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { prng, randomForm, simulate, hdrLen } from './form.mjs';

const SAMPLES = JSON.parse(fs.readFileSync(new URL('./samples.json', import.meta.url), 'utf8')).map((w) => w.map(([t, up, len]) => ({ t, up: !!up, len })));
export const formSeed = (key, i) => crypto.createHash('sha256').update(`lave:${key}:${i}`).digest().readUInt32LE(0);

// Портрет формы: что видно наблюдателю в первых 50 пакетах потока, усреднённо по нескольким прогонам.
const BINS = 16, OFFS = 24, binOf = (len) => Math.min(BINS - 1, Math.floor(Math.log2(Math.max(8, len) / 8) * 2));
function portrait(form, seed) {
  const v = new Float64Array(2 * BINS + 12 + 4 * OFFS), R = prng(seed); let n = 0, ob = 0, ab = 0, op = 0, ip = 0;
  for (let s = 0; s < 10; s++) {
    const inner = SAMPLES[(seed + s * 7) % SAMPLES.length], r = simulate(form, inner, R.int(1, 2 ** 31));
    ob += r.outerBytes; ab += inner.reduce((x, p) => x + 44 + p.len, 0); op += r.pk.length; ip += inner.length + 2;
    const pk = r.pk.filter((p, i) => i < 50 && p.t - r.pk[0].t <= 10); if (pk.length < 10) continue; n++;
    const max = Math.max(...pk.map((p) => p.len)), sizes = new Set(pk.map((p) => p.len));
    for (const p of pk) v[(p.up ? 0 : BINS) + binOf(p.len)] += 1 / pk.length;
    let o = 2 * BINS;
    v[o++] += pk.filter((p) => p.len === max).length / pk.length; v[o++] += pk.filter((p) => p.len <= 48).length / pk.length;
    v[o++] += sizes.size / pk.length; v[o++] += pk.filter((p) => p.up).length / pk.length; v[o++] += max / 1420;
    v[o++] += new Set(pk.slice(0, 5).map((p) => p.len)).size / 5;
    for (let i = 0; i < 6; i++) v[o++] += (pk[i].up ? 1 : -1) * pk[i].len / 1420;
    for (const up of [true, false]) {
      const d = pk.filter((p) => p.up === up && p.d.length > OFFS); if (d.length < 3) { o += 2 * OFFS; continue }
      for (let k = 0; k < OFFS; k++) { const c = new Map(); let sum = 0; for (const p of d) { c.set(p.d[k], (c.get(p.d[k]) || 0) + 1); sum += p.d[k] } v[o++] += Math.max(...c.values()) / d.length; v[o++] += sum / d.length / 255 }
    }
  }
  return { v: Array.from(v, (x) => x / Math.max(1, n)), over: ob / ab - 1, packets: op / ip - 1 };
}

export function makeStock(key, opts = {}) {
  const { size = 16, candidates = 60, maxOver = 0.05, maxPackets = 0.15, taken = [] } = opts;
  const cands = [], starts = new Set(taken); let tried = 0;
  const clash = (form) => { const s = Buffer.from(form.hdr[0].u).toString('hex'); for (const t of starts) if (t.startsWith(s) || s.startsWith(t)) return true; return false };
  while (cands.length < candidates && tried < candidates * 60) {
    const form = randomForm(formSeed(key, tried++)); if (clash(form)) continue;
    const p = portrait(form, form.id % 1000); if (p.over > maxOver || p.packets > maxPackets) continue;
    starts.add(Buffer.from(form.hdr[0].u).toString('hex')); cands.push({ form, ...p });
  }
  if (cands.length < size) throw new Error('lave: из ключа не набралось форм на запас');
  // приводим признаки к одному масштабу и считаем непохожесть
  const D = cands[0].v.length, mean = new Float64Array(D), sd = new Float64Array(D);
  for (const c of cands) c.v.forEach((x, i) => { mean[i] += x / cands.length });
  for (const c of cands) c.v.forEach((x, i) => { sd[i] += (x - mean[i]) ** 2 / cands.length });
  const z = cands.map((c) => c.v.map((x, i) => sd[i] > 1e-12 ? Math.max(-3, Math.min(3, (x - mean[i]) / Math.sqrt(sd[i]))) : 0));
  const dist = (a, b) => { let s = 0; for (let i = 0; i < D; i++) s += Math.abs(z[a][i] - z[b][i]); return s / D };
  // запас: начинаем с самой особенной (дальше всех от соседей), дальше — самая далёкая от уже взятых
  const near = (a) => cands.map((_, b) => b === a ? Infinity : dist(a, b)).sort((x, y) => x - y).slice(0, 5).reduce((x, y) => x + y, 0);
  const chain = [cands.map((_, a) => a).sort((a, b) => near(b) - near(a))[0]];
  while (chain.length < size) { const rest = cands.map((_, a) => a).filter((a) => !chain.includes(a)); chain.push(rest.sort((a, b) => Math.min(...chain.map((c) => dist(b, c))) - Math.min(...chain.map((c) => dist(a, c))))[0]) }
  const raw = chain.map((a) => chain.map((b) => a === b ? 0 : dist(a, b))), top = Math.max(...raw.flat());
  return {
    v: 1, forms: chain.map((a) => cands[a].form),
    dist: raw.map((row) => row.map((x) => Math.round(255 * x / top))),
    info: { tried, over: chain.map((a) => +cands[a].over.toFixed(4)), packets: chain.map((a) => +cands[a].packets.toFixed(4)) },
  };
}
export { portrait };

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  // node factory.mjs ключ [размер] [--taken hex,hex] [--candidates N]
  const [, , key = 'test', size = '16', ...rest] = process.argv, opt = (n) => { const i = rest.indexOf('--' + n); return i >= 0 ? rest[i + 1] : undefined };
  process.stdout.write(JSON.stringify(makeStock(key, { size: +size, taken: (opt('taken') || '').split(',').filter(Boolean), ...(opt('candidates') ? { candidates: +opt('candidates') } : {}) })));
}
