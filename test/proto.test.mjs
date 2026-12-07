// Переключение протоколов на основном сервере: Hysteria2 и ворота Basalt делят UDP 443.
// Помощник-заглушка ведёт себя как сервер: Xray с Hysteria2 не встаёт, пока порт держат ворота, и ворота не встают,
// пока порт держит Xray. Быстрые нажатия подряд не должны оставлять Xray лежать (так было 02.12.2026).
// Запуск: node --test --test-timeout=60000 --test-force-exit test/proto.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:net';
import { mkdtempSync, writeFileSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const dir = mkdtempSync(join(tmpdir(), 'mp-proto-'));
const SOCK = process.platform === 'win32' ? `\\\\.\\pipe\\monolit-proto-test-${process.pid}` : join(dir, 'agent.sock');
process.env.MP_AGENT_SOCK = SOCK; process.env.MP_MODE = 'bare'; process.env.MP_DATA = dir; process.env.MP_GATE_DIR = dir; process.env.MP_FIREWALL = '0';
writeFileSync(join(dir, `monolit-gate-linux-${process.arch === 'arm64' ? 'arm64' : 'amd64'}`), 'сборка ворот');
const CFG = join(dir, 'config.json');
const cert = { certificates: [{ certificateFile: '/c.pem', keyFile: '/k.pem' }] };
writeFileSync(CFG, JSON.stringify({ api: { tag: 'api', listen: '127.0.0.1:10085' }, stats: {}, routing: { rules: [] },
  inbounds: [
    { tag: 'vsRAWtlsVISION', protocol: 'vless', listen: '0.0.0.0', port: 443, settings: { clients: [], decryption: 'none', fallbacks: [{ dest: '/dev/shm/monolit-h1.sock', xver: 1 }] }, streamSettings: { network: 'raw', security: 'tls', tlsSettings: { ...cert, alpn: ['h2', 'http/1.1'] } } },
    { tag: 'Hysteria2', protocol: 'hysteria', listen: '0.0.0.0', port: 443, settings: { version: 2, clients: [] }, streamSettings: { network: 'hysteria', security: 'tls', tlsSettings: cert } },
    { tag: 'vsXHTTPtls', protocol: 'vless', listen: '127.0.0.1', port: 3333, settings: { clients: [], decryption: 'none' }, streamSettings: { network: 'xhttp', xhttpSettings: { path: '/x' } } },
  ], outbounds: [{ tag: 'direct', protocol: 'freedom' }] }));

// ---------- сервер-заглушка ----------
const srv = { xray: 'hy2', gate: false, log: [], badRestarts: 0, slow: 60 };   // xray: 'hy2' | 'plain' | 'down'
const hasHy2 = () => JSON.parse(readFileSync(CFG, 'utf8')).inbounds.some((i) => i.protocol === 'hysteria');
const agentSrv = createServer((c) => {
  let buf = '';
  c.setEncoding('utf8');
  c.on('data', async (d) => {
    buf += d; if (!buf.includes('\n')) return;
    const line = buf.trim(); buf = ''; srv.log.push(line);
    let code = 0, out = '';
    await new Promise((r) => setTimeout(r, srv.slow));   // помощник не мгновенный: гонки проявляются
    if (line === 'xray-restart') {
      const hy = hasHy2();
      if (hy && srv.gate) { srv.xray = 'down'; srv.badRestarts++; code = 1; out = 'failed' } else { srv.xray = hy ? 'hy2' : 'plain'; out = 'active' }
    } else if (line === 'gate on' || line === 'gate restart') {
      if (srv.xray === 'hy2') { code = 1; out = 'listen udp 0.0.0.0:443: bind: address already in use' } else srv.gate = true;
    } else if (line === 'gate off') srv.gate = false;
    c.end(out + '\n__EXIT ' + code + '\n');
  });
});
await new Promise((ok) => agentSrv.listen(SOCK, ok));

const { openDb } = await import('../server/db.mjs');
const { Xray, ENC_TAG, ENC_SOCK, encPath, encKeys } = await import('../server/xray.mjs');
const { createManager } = await import('../server/manage.mjs');
const db = openDb(join(dir, 'm.db'));
let syncing = Promise.resolve();
const queue = (fn) => { const p = syncing.then(fn); syncing = p.catch(() => {}); return p };
const mgr = createManager({ db, xray: new Xray({ config: CFG }), queue, log: () => {}, activeUsers: () => [], onRestart: () => {} });
await mgr.start();
const settle = async (r) => { if (r?.pending) await mgr.server.wait(r.job, 20000); await new Promise((ok) => queue(ok)) };
const state = () => mgr.stateForAdmin().proto;
const consistent = (what) => {
  const p = state();
  assert.notEqual(srv.xray, 'down', what + ': Xray лежит');
  assert.equal(srv.xray === 'hy2', !!p.hy2, what + ': Hysteria2 в настройках и на деле расходятся');
  assert.equal(srv.gate, !!p.basalt, what + ': ворота в настройках и на деле расходятся');
  assert.ok(!(p.hy2 && p.basalt), what + ': Hysteria2 и Basalt включены вместе');
};

test('после установки работает Hysteria2, ворот нет', () => {
  assert.equal(state().hy2, true); assert.equal(!!state().basalt, false); consistent('старт');
});

test('включение Basalt: сначала Xray без Hysteria2, потом ворота', async () => {
  const r = await mgr.proto.set({ basalt: true }); assert.equal(r.ok, true); await settle(r);
  assert.equal(state().basalt, true); assert.equal(state().hy2, false); consistent('Basalt включён');
  const i = srv.log.lastIndexOf('xray-restart'), g = srv.log.findLastIndex((l) => l.startsWith('gate ') && l !== 'gate off');
  assert.ok(i >= 0 && g > i, 'ворота запускаются после перезапуска Xray, а не раньше');
  // запасной путь по TCP — тоже через ворота: порт входа XHTTP, куда шлёт nginx, слушают они, сам вход — на сокете
  const xh = JSON.parse(readFileSync(CFG, 'utf8')).inbounds.find((x) => x.tag === 'vsXHTTPtls');
  assert.deepEqual([xh.listen, xh.port], ['/dev/shm/monolit-xm.sock,0666', 3333]);
  const gc = JSON.parse(readFileSync(join(dir, 'gate', 'gate.json'), 'utf8'));
  assert.deepEqual([gc.tunnel, gc.h2], ['unix:/dev/shm/monolit-xm.sock', 'tcp:127.0.0.1:3333']);
  assert.equal(mgr.basalt().pad, 2);
  // рядом встал вход XHTTP с шифрованием VLESS и Vision для чужих приложений: свой сокет, путь — продолжение пути
  // обычного входа, а разводят два пути ворота
  const cfg = JSON.parse(readFileSync(CFG, 'utf8')), xe = cfg.inbounds.find((x) => x.tag === ENC_TAG);
  assert.deepEqual([xe.listen, xe.port, xe.streamSettings.network, xe.streamSettings.xhttpSettings.path], [ENC_SOCK + ',0666', undefined, 'xhttp', '/' + encPath('x')]);
  assert.equal(xe.settings.decryption, encKeys(db).dec);
  assert.deepEqual([gc.path, gc.path2, gc.tunnel2], ['/x', '/' + encPath('x'), 'unix:' + ENC_SOCK]);
  assert.equal(new Xray({ config: CFG }).detect().xhttp.tag, 'vsXHTTPtls');   // обычным входом XHTTP он не считается
});

test('возврат на Hysteria2: ворота гасятся перед перезапуском Xray', async () => {
  const r = await mgr.proto.set({ hy2: true }); await settle(r);
  assert.equal(state().hy2, true); assert.equal(state().basalt, false); consistent('Hysteria2 включён');
  assert.ok(srv.log.lastIndexOf('gate off') < srv.log.lastIndexOf('xray-restart'));
  assert.equal(JSON.parse(readFileSync(CFG, 'utf8')).inbounds.find((x) => x.tag === 'vsXHTTPtls').listen, '127.0.0.1');   // вход XHTTP вернулся на свой порт
  assert.equal(JSON.parse(readFileSync(CFG, 'utf8')).inbounds.some((x) => x.tag === ENC_TAG), false);   // без ворот второй путь развести некому: входа с шифрованием нет
  assert.equal(srv.badRestarts, 0);
});

test('Basalt и сразу Hysteria2, не дожидаясь: Xray не падает, остаётся последний выбор', async () => {
  const a = mgr.proto.set({ basalt: true }), b = mgr.proto.set({ hy2: true });   // два нажатия подряд
  const [ra, rb] = await Promise.all([a, b]); await settle(ra); await settle(rb);
  consistent('два нажатия подряд');
  assert.equal(state().hy2, true, 'последним включали Hysteria2'); assert.equal(state().basalt, false);
  assert.equal(srv.badRestarts, 0, 'ни одного перезапуска Xray в занятый порт');
});

test('Hysteria2 и сразу Basalt: то же в обратном порядке', async () => {
  const a = mgr.proto.set({ hy2: true }), b = mgr.proto.set({ basalt: true });
  const [ra, rb] = await Promise.all([a, b]); await settle(ra); await settle(rb);
  consistent('обратный порядок');
  assert.equal(state().basalt, true); assert.equal(state().hy2, false);
  assert.equal(srv.badRestarts, 0);
});

test('пять переключений подряд без пауз', async () => {
  const rs = await Promise.all([{ hy2: true }, { basalt: true }, { hy2: true }, { basalt: true }, { hy2: true }].map((b) => mgr.proto.set(b)));
  for (const r of rs) await settle(r);
  consistent('пять подряд'); assert.equal(state().hy2, true); assert.equal(srv.badRestarts, 0);
  agentSrv.close();
});
