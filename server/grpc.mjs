// Разговор с API Xray по gRPC без внешних пакетов: одно соединение HTTP/2 на всё время работы и простейший protobuf.
// Раньше каждый вызов запускал `xray api …` отдельным процессом: раз в минуту по процессу на каждого человека в сети
// и сотни процессов на полную сверку (08.12.2026). Нужные сообщения — плоские: строки, числа, вложенные сообщения
import { connect } from 'node:http2';

// ---------- protobuf ----------
const varint = (n) => {
  const out = []; let v = BigInt(n);
  do { let b = Number(v & 0x7fn); v >>= 7n; if (v) b |= 0x80; out.push(b) } while (v);
  return Buffer.from(out);
};
const key = (field, wire) => varint((field << 3) | wire);
// поле: строка, байты или вложенное сообщение (Buffer) — тип 2; число или true — тип 0. Пустое и false не пишем
export const msg = (fields) => Buffer.concat(fields.flatMap(([f, v]) => {
  if (v === undefined || v === null || v === false || v === '' ) return [];
  if (typeof v === 'number' || typeof v === 'bigint' || v === true) return [key(f, 0), varint(v === true ? 1 : v)];
  const b = Buffer.isBuffer(v) ? v : Buffer.from(String(v));
  return [key(f, 2), varint(b.length), b];
}));

// разбор: { номер поля: [значения] }, значение — Buffer (тип 2) или BigInt (тип 0)
export function parse(buf) {
  const out = {}; let i = 0;
  const rv = () => { let r = 0n, s = 0n, b; do { if (i >= buf.length) throw new Error('protobuf: обрыв'); b = buf[i++]; r |= BigInt(b & 0x7f) << s; s += 7n } while (b & 0x80); return r };
  while (i < buf.length) {
    const k = Number(rv()), f = k >> 3, w = k & 7;
    let v;
    if (w === 0) v = rv();
    else if (w === 2) { const n = Number(rv()); v = buf.subarray(i, i + n); i += n }
    else if (w === 1) { v = buf.readBigUInt64LE(i); i += 8 }
    else if (w === 5) { v = BigInt(buf.readUInt32LE(i)); i += 4 }
    else throw new Error('protobuf: тип ' + w);
    (out[f] ||= []).push(v);
  }
  return out;
}
export const str = (v) => v ? Buffer.from(v).toString('utf8') : '';
export const num = (v) => v === undefined ? 0 : Number(BigInt.asIntN(64, BigInt(v)));

// ---------- gRPC ----------
export function createGrpc(addr, { timeout = 8000 } = {}) {
  let sess = null;
  const session = () => {
    if (sess && !sess.closed && !sess.destroyed) return sess;
    const s = connect('http://' + addr);
    s.on('error', () => {}); s.on('close', () => { if (sess === s) sess = null });
    s.unref?.();   // соединение не держит процесс живым
    sess = s;
    return s;
  };
  function call(path, body = Buffer.alloc(0), ms = timeout) {
    return new Promise((res, rej) => {
      let req, done = false;
      const fail = (e) => { if (!done) { done = true; clearTimeout(t); req?.close?.(); rej(e) } };
      const t = setTimeout(() => { fail(new Error('API Xray не ответил за ' + ms / 1000 + ' с')); sess?.destroy(); sess = null }, ms);
      try { req = session().request({ ':method': 'POST', ':path': path, 'content-type': 'application/grpc', te: 'trailers' }) }
      catch (e) { sess = null; return fail(e) }
      const chunks = []; let status = null, message = '';
      req.on('response', (h) => { if (h['grpc-status'] !== undefined) { status = h['grpc-status']; message = h['grpc-message'] || '' } });
      req.on('trailers', (h) => { status = h['grpc-status']; message = h['grpc-message'] || '' });
      req.on('data', (c) => chunks.push(c));
      req.on('error', fail);
      req.on('end', () => {
        if (done) return;
        done = true; clearTimeout(t);
        if (status !== null && String(status) !== '0') return rej(Object.assign(new Error(decodeURIComponent(message) || 'gRPC ' + status), { code: Number(status) }));
        const b = Buffer.concat(chunks);
        res(b.length >= 5 ? b.subarray(5, 5 + b.readUInt32BE(1)) : Buffer.alloc(0));
      });
      const head = Buffer.alloc(5); head.writeUInt32BE(body.length, 1);
      req.end(Buffer.concat([head, body]));
    });
  }
  return { call, close: () => { sess?.close(); sess = null } };
}

// ---------- сервисы Xray ----------
const S = '/xray.app.stats.command.StatsService/', H = '/xray.app.proxyman.command.HandlerService/';
export function xrayApi(addr, opts) {
  const g = createGrpc(addr, opts);
  return {
    close: g.close,
    sys: () => g.call(S + 'GetSysStats', Buffer.alloc(0), 4000),
    // [{ name, value }]
    async query(pattern, reset) { const r = parse(await g.call(S + 'QueryStats', msg([[1, pattern], [2, !!reset]]))); return (r[1] || []).map((b) => { const s = parse(b); return { name: str(s[1]?.[0]), value: num(s[2]?.[0]) } }) },
    async onlineUsers() { return (parse(await g.call(S + 'GetAllOnlineUsers'))[1] || []).map(str) },
    // { ip: unix-время }
    async onlineIps(email) {
      const r = parse(await g.call(S + 'GetStatsOnlineIpList', msg([[1, email]]))), ips = {};
      for (const e of r[2] || []) { const kv = parse(e); ips[str(kv[1]?.[0])] = num(kv[2]?.[0]) }
      return ips;
    },
    // почты людей на входе
    async inboundEmails(tag) { return (parse(await g.call(H + 'GetInboundUsers', msg([[1, tag]])))[1] || []).map((u) => str(parse(u)[2]?.[0])).filter(Boolean) },
    removeUser: (tag, email) => g.call(H + 'AlterInbound', msg([[1, tag], [2, msg([[1, 'xray.app.proxyman.command.RemoveUserOperation'], [2, msg([[1, email]])]])]])),
  };
}
