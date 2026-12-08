// Разговор с API Xray по gRPC (grpc.mjs) — на настоящем Xray, если его сборка есть на этой машине (MP_TEST_XRAY)
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { msg, parse, str, num, xrayApi } from '../server/grpc.mjs';
import { Xray } from '../server/xray.mjs';

test('protobuf: вложенные сообщения, числа больше 2^32, пустые поля не пишутся', () => {
  const b = msg([[1, 'abc'], [2, 5_000_000_000], [3, msg([[1, 'x']])], [4, ''], [5, false], [6, true]]);
  const p = parse(b);
  assert.equal(str(p[1][0]), 'abc');
  assert.equal(num(p[2][0]), 5_000_000_000);
  assert.equal(str(parse(p[3][0])[1][0]), 'x');
  assert.equal(p[4], undefined); assert.equal(p[5], undefined);
  assert.equal(num(p[6][0]), 1);
});

const BIN = [process.env.MP_TEST_XRAY, 'C:/Users/pogra/v2rayN/bin/xray/xray.exe', '/usr/local/bin/xray'].find((f) => f && existsSync(f));
const freePort = () => new Promise((res) => { const s = createServer(); s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => res(p)) }) });

test('API Xray по gRPC: жив, люди входа, снятие, трафик, кто в сети', { skip: !BIN && 'нет сборки Xray (MP_TEST_XRAY)' }, async () => {
  const dir = mkdtempSync(join(tmpdir(), 'mp-grpc-')), api = await freePort(), port = await freePort();
  const cfg = {
    log: { loglevel: 'warning' },
    api: { tag: 'api', listen: '127.0.0.1:' + api, services: ['HandlerService', 'StatsService'] },
    stats: {}, policy: { levels: { 0: { statsUserUplink: true, statsUserDownlink: true, statsUserOnline: true } } },
    inbounds: [{ tag: 'vsRAWtlsVISION', listen: '127.0.0.1', port, protocol: 'vless',
      settings: { decryption: 'none', clients: [{ id: '11111111-2222-3333-4444-555555555555', email: 'mp-1' }, { id: '11111111-2222-3333-4444-555555555556', email: 'mp-2' }] } }],
    outbounds: [{ protocol: 'freedom' }],
  };
  const f = join(dir, 'config.json'); writeFileSync(f, JSON.stringify(cfg));
  const p = spawn(BIN, ['run', '-c', f], { stdio: 'ignore' });
  const x = xrayApi('127.0.0.1:' + api, { timeout: 3000 });
  try {
    let up = false;
    for (let i = 0; i < 50 && !up; i++) { try { await x.sys(); up = true } catch { await new Promise((r) => setTimeout(r, 100)) } }
    assert.ok(up, 'API не поднялся');
    assert.deepEqual((await x.inboundEmails('vsRAWtlsVISION')).sort(), ['mp-1', 'mp-2']);
    await x.removeUser('vsRAWtlsVISION', 'mp-2');
    assert.deepEqual(await x.inboundEmails('vsRAWtlsVISION'), ['mp-1']);
    await assert.rejects(x.removeUser('vsRAWtlsVISION', 'mp-9'), /not found/i);   // нет такого — понятная ошибка
    assert.deepEqual(await x.query('user>>>mp-', true), []);   // трафика не было
    assert.deepEqual(await x.onlineUsers(), []);
    await assert.rejects(x.inboundEmails('нет-такого'), /handler|not found/i);

    // класс Xray: те же вызовы через gRPC, снятие без такого человека — не ошибка
    const xr = new Xray({ bin: BIN, config: f, api: '127.0.0.1:' + api });
    assert.equal(await xr.apiAlive(), true);
    assert.deepEqual(await xr.takeTraffic(), {});
    assert.deepEqual(await xr.online(), {});
    await xr.rmu('vsRAWtlsVISION', ['mp-9', 'mp-1']);   // mp-9 нет — снятие остальных не прерывается
    assert.deepEqual(await x.inboundEmails('vsRAWtlsVISION'), []);
    assert.equal(xr.apiErr, undefined);
    assert.deepEqual([...await xr.inboundEmails('vsRAWtlsVISION')], []);
    xr.g.close();
  } finally { x.close(); p.kill(); rmSync(dir, { recursive: true, force: true }) }
});

test('сверка по разнице: лишних снимает, недостающих добавляет, ноды не трогает', { skip: !BIN && 'нет сборки Xray (MP_TEST_XRAY)' }, async () => {
  const dir = mkdtempSync(join(tmpdir(), 'mp-rec-')), api = await freePort(), port = await freePort();
  const id = (n) => '11111111-2222-3333-4444-55555555555' + n;
  const cfg = {
    log: { loglevel: 'warning' },
    api: { tag: 'api', listen: '127.0.0.1:' + api, services: ['HandlerService', 'StatsService'] },
    stats: {},
    inbounds: [{ tag: 'vsXHTTP', listen: '127.0.0.1', port, protocol: 'vless', streamSettings: { network: 'xhttp', xhttpSettings: { path: '/p' } },
      settings: { decryption: 'none', clients: [{ id: id(1), email: 'mp-1' }, { id: id(2), email: 'mp-2' }, { id: id(5), email: 'mpn-5' }] } }],
    outbounds: [{ protocol: 'freedom' }],
  };
  const f = join(dir, 'config.json'); writeFileSync(f, JSON.stringify(cfg));
  const p = spawn(BIN, ['run', '-c', f], { stdio: 'ignore' });
  const xr = new Xray({ bin: BIN, config: f, api: '127.0.0.1:' + api });
  try {
    let up = false;
    for (let i = 0; i < 50 && !up; i++) { up = await xr.apiAlive(); if (!up) await new Promise((r) => setTimeout(r, 100)) }
    assert.ok(up, 'API не поднялся');
    const r = await xr.reconcile([{ id: 1, uuid: id(1) }, { id: 3, uuid: id(3) }], ['xhttp']);
    assert.deepEqual(r, { added: 1, removed: 1 });
    assert.deepEqual([...await xr.inboundEmails('vsXHTTP')].sort(), ['mp-1', 'mp-3', 'mpn-5']);
    assert.deepEqual(await xr.reconcile([{ id: 1, uuid: id(1) }, { id: 3, uuid: id(3) }], ['xhttp']), { added: 0, removed: 0 });   // второй проход ничего не делает
    xr.g.close();
  } finally { p.kill(); rmSync(dir, { recursive: true, force: true }) }
});

test('detect: разбирает config.json один раз, пока файл не сменился', () => {
  const dir = mkdtempSync(join(tmpdir(), 'mp-det-')), f = join(dir, 'config.json');
  const cfg = (port) => ({ inbounds: [{ tag: 'vsRAWtlsVISION', port, protocol: 'vless', streamSettings: { network: 'raw', security: 'reality' } }] });
  writeFileSync(f, JSON.stringify(cfg(443)));
  const xr = new Xray({ bin: 'нет', config: f, api: '' });
  let reads = 0; const read = xr.read.bind(xr); xr.read = () => { reads++; return read() };
  assert.equal(xr.detect().vision.port, 443);
  xr.detect().vision.port = 1;                  // чужая правка не портит кэш
  assert.equal(xr.detect().vision.port, 443);
  assert.equal(reads, 1);
  writeFileSync(f, JSON.stringify(cfg(8443)));   // файл сменился — разбор заново
  assert.equal(xr.detect().vision.port, 8443);
  assert.equal(reads, 2);
  rmSync(dir, { recursive: true, force: true });
});
