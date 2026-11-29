// Журналы клиентов. monolit client с включённым «Делиться журналом» присылает сюда новые строки своего
// журнала: POST /s/<ключ подписки>/log, тело — текст. Нужны, чтобы разбирать жалобы «пропал интернет», не
// выпрашивая у человека снимки экрана. Хранятся файлами рядом с базой: u<id>.log и прошлый u<id>.log.1,
// каждый не больше MAX — диск не растёт без предела. Содержимое не разбирается и никуда дальше не уходит
import { appendFileSync, existsSync, mkdirSync, renameSync, statSync } from 'node:fs';
import { join } from 'node:path';

export const POST_MAX = 60 * 1024;        // тело одной посылки: nginx пускает до 64 КБ
const MAX = 2 * 1024 * 1024;              // размер файла, после которого он становится прошлым
const GAP_MS = 3000;                      // чаще одной посылки за столько от человека не берём

// clean: только печатный текст и переводы строк — в файл не должно попасть ничего, что сломает его чтение
export const clean = (s) => String(s).replace(/\r\n?/g, '\n').replace(/[^\n\t\x20-\x7e -￿]/g, '');
const tag = (s, n) => clean(s || '').replace(/[\n\t]/g, ' ').slice(0, n);

export function createClientLog({ dir, now = () => Date.now() }) {
  const last = new Map();   // id человека → когда была посылка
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
    return 'ok';
  }
  return { add, file: (id) => join(dir, `u${id}.log`) };
}
