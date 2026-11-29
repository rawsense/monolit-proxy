import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, existsSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createClientLog, clean } from '../server/clientlog.mjs';

test('журнал клиента: посылки дописываются с шапкой, слишком частые не берём, мусорные байты вычищаются', () => {
  const dir = mkdtempSync(join(tmpdir(), 'mp-clog-'));
  let t = Date.UTC(2026, 10, 29, 9, 0, 0);
  const cl = createClientLog({ dir: join(dir, 'clientlog'), now: () => t });
  const u = { id: 7, name: 'pavel' };
  assert.equal(cl.add(u, '  \n'), 'empty');
  assert.equal(cl.add(u, '12:23:48 замер не ответил\r\n12:23:52 снова отвечает\x00\x1b[31m', { hwid: 'abcdef0123456789', os: 'android', osVer: '15', model: 'POCO X7 Pro\nподделка', ua: 'monolit-client/0.1.0', ip: '178.176.75.146' }), 'ok');
  assert.equal(cl.add(u, 'сразу вторая'), 'busy');
  t += 5000;
  assert.equal(cl.add(u, 'через пять секунд'), 'ok');
  const s = readFileSync(cl.file(7), 'utf8');
  assert.match(s, /^=== 2026-11-29T09:00:00\.000Z pavel \| устройство abcdef012345 \| android 15 \| POCO X7 Pro подделка \| monolit-client\/0\.1\.0 \| с адреса 178\.176\.75\.146\n12:23:48 замер не ответил\n12:23:52 снова отвечает\[31m\n=== /);
  assert.ok(s.endsWith('через пять секунд\n') && !s.includes('сразу вторая') && !s.includes('\x00') && !s.includes('\x1b'));
  assert.equal(clean('a\rb\r\nc'), 'a\nb\nc');
  rmSync(dir, { recursive: true, force: true });
});

test('журнал клиента: файл не растёт без предела — полный становится прошлым', () => {
  const dir = mkdtempSync(join(tmpdir(), 'mp-clog-'));
  let t = 1e12;
  const cl = createClientLog({ dir, now: () => (t += 10_000) });
  const u = { id: 1, name: 'ПК' }, chunk = 'строка журнала\n'.repeat(3500);   // около 50 КБ на диске
  for (let i = 0; i < 60; i++) assert.equal(cl.add(u, chunk), 'ok');
  assert.ok(existsSync(cl.file(1) + '.1'), 'прошлый файл появился');
  assert.ok(readFileSync(cl.file(1)).length <= 2 * 1024 * 1024 * 2.1 && readFileSync(cl.file(1) + '.1').length > 1024 * 1024);
  rmSync(dir, { recursive: true, force: true });
});
