// Журналы клиентов. monolit client с включённым «Делиться журналом» присылает сюда новые строки своего
// журнала: POST /s/<ключ подписки>/log, тело — текст. Нужны, чтобы разбирать жалобы «пропал интернет», не
// выпрашивая у человека снимки экрана. Хранятся файлами рядом с базой: u<id>.log и прошлый u<id>.log.1,
// каждый не больше MAX — диск не растёт без предела. Содержимое не разбирается и никуда дальше не уходит
import { appendFileSync, existsSync, mkdirSync, readdirSync, renameSync, rmSync, statSync } from 'node:fs';
import { join } from 'node:path';

export const POST_MAX = 60 * 1024;        // тело одной посылки: nginx пускает до 64 КБ
const MAX = 2 * 1024 * 1024;              // размер файла, после которого он становится прошлым
const GAP_MS = 3000;                      // чаще одной посылки за столько от человека не берём
const TOTAL = 256 * 1024 * 1024;          // вся папка: сверх — удаляются самые старые прошлые файлы, потом текущие
const TOTAL_EVERY = 10 * 60 * 1000;       // размер папки считаем не чаще раза в 10 минут

// clean: только печатный текст и переводы строк — в файл не должно попасть ничего, что сломает его чтение
export const clean = (s) => String(s).replace(/\r\n?/g, '\n').replace(/[^\n\t\x20-\x7e -￿]/g, '');
const tag = (s, n) => clean(s || '').replace(/[\n\t]/g, ' ').slice(0, n);

export function createClientLog({ dir, now = () => Date.now() }) {
  const last = new Map();   // id человека → когда была посылка
  let totalAt = 0;
  // папка не растёт без предела: файл на человека ограничен, но людей может быть много
  function trim(t) {
    if (t - totalAt < TOTAL_EVERY) return;
    totalAt = t;
    let fs = [];
    try { fs = readdirSync(dir).map((n) => { const p = join(dir, n), st = statSync(p); return { p, size: st.size, at: st.mtimeMs, old: n.endsWith('.1') } }) } catch { return }
    let sum = fs.reduce((a, f) => a + f.size, 0);
    for (const f of fs.sort((a, b) => (b.old - a.old) || (a.at - b.at))) { if (sum <= TOTAL) break; rmSync(f.p, { force: true }); sum -= f.size }
  }
  // add: дописать посылку. Возвращает 'ok', 'busy' (слишком часто) или 'empty'
  function add(user, text, meta = {}) {
    const body = clean(text).trim();
    if (!body) return 'empty';
    const t = now();
    if (t - (last.get(user.id) || 0) < GAP_MS) return 'busy';
    last.set(user.id, t);
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const f = join(dir, `u${user.id}.log`);
    if (existsSync(f) && statSync(f).size + Buffer.byteLength(body) > MAX) renameSync(f, f + '.1');
    const head = `=== ${new Date(t).toISOString()} ${tag(user.name, 40)} | устройство ${tag(meta.hwid, 12) || '?'} | ${tag(meta.os, 20) || '?'} ${tag(meta.osVer, 20)} | ${tag(meta.model, 40) || '?'} | ${tag(meta.ua, 60) || '?'} | с адреса ${tag(meta.ip, 45) || '?'}\n`;
    appendFileSync(f, head + body + '\n', { mode: 0o600 });
    trim(t);
    return 'ok';
  }
  // человека удалили — его журналы тоже (08.12.2026: раньше оставались навсегда)
  function remove(id) { last.delete(id); for (const n of [`u${id}.log`, `u${id}.log.1`]) rmSync(join(dir, n), { force: true }) }
  return { add, remove, file: (id) => join(dir, `u${id}.log`) };
}
