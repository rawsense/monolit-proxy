// Прямой вход по UDP только с названных адресов.
// Зачем: адрес сервера живёт, пока на него из России не ходят напрямую кто попало; прямой путь нужен хозяину
// из дома ради скорости. Hysteria2 и AmneziaWG этого сервера закрываются для всех, кроме списка и нод; сканер или
// клиент с чужой подпиской до них не достучится (30.11.2026: адрес заблокирован в день, когда на него пошли лишние).
// TCP 443 не трогаем: на нём сайт, админка и подписки, закрыть его — отрезать себе вход.
// Правила ставит помощник на хосте (agent.sh guard), цепочка своя и после перезагрузки сервера ставится заново.

const V4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\/(\d{1,2}))?$/;
export function validIp(s) {
  const m = V4.exec(String(s || ''));
  return !!m && m.slice(1, 5).every((x) => Number(x) < 256) && (m[5] === undefined || (Number(m[5]) >= 8 && Number(m[5]) <= 32));
}
const PRIVATE = /^(10\.|127\.|0\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/;

// Строки списка: «адрес» или «адрес пометка». Плохие строки — в bad, чтобы показать человеку, а не молча выкинуть
export function parseList(text) {
  const items = [], bad = [];
  for (const raw of String(text || '').split(/\r?\n/)) {
    const line = raw.trim(); if (!line) continue;
    const [ip, ...note] = line.split(/\s+/);
    if (validIp(ip) && !items.some((i) => i.ip === ip)) items.push({ ip, note: note.join(' ').slice(0, 40) });
    else if (!validIp(ip)) bad.push(line.slice(0, 60));
  }
  return { items: items.slice(0, 32), bad };
}

// Команда помощнику. Включено, но закрывать нечего (нет входов по UDP) или некого пускать — правила снимаются:
// пустой список закрыл бы вход всем, включая хозяина
export function guardCmd({ on, ips = [], nodes = [], ports = [] }) {
  const p = [...new Set(ports.map(Number).filter((n) => n >= 1 && n <= 65535))];
  const a = [...new Set([...ips, ...nodes].filter(validIp))];
  if (!on || !p.length || !a.length) return 'guard off';
  return `guard ${p.join(',')} ${a.join(',')}`;
}

// Адрес посетителя годится в список, если это обычный внешний адрес: не наш собственный и не адрес ноды
// (так выглядит вход в админку через VPN — тогда это адрес сервера, а не дома)
export function visitorIp(ip, own, nodes) {
  ip = String(ip || '').replace(/^::ffff:/, '');
  return validIp(ip) && !ip.includes('/') && !PRIVATE.test(ip) && !own.has(ip) && !nodes.includes(ip) ? ip : '';
}

export function createGuard({ get, set, agent, ports, nodes, own, log = () => {} }) {
  const read = () => ({ on: get('guard_on') === '1', ...parseList(get('guard_ips') || '') });
  let last = '';
  async function apply(force = false) {
    const s = read(), cmd = guardCmd({ on: s.on, ips: s.items.map((i) => i.ip), nodes: nodes(), ports: ports() });
    if (cmd === last && !force) return { ok: true };
    const r = await agent(cmd, 20000);
    if (r.code !== 0) { log('прямой вход по UDP: правила не применились: ' + (r.out || 'помощник не ответил').trim().split('\n').pop()); return { ok: false, error: (r.out || '').trim().split('\n').pop() || 'Помощник на сервере не ответил' } }
    if (cmd !== last) log(cmd === 'guard off' ? 'прямой вход по UDP открыт всем' : `прямой вход по UDP: только ${cmd.split(' ')[2].split(',').length} адр., порты ${cmd.split(' ')[1]}`);
    last = cmd;
    return { ok: true };
  }
  return {
    apply,
    state(visitor) {
      const s = read(), p = ports();
      return { on: s.on, list: s.items.map((i) => i.note ? `${i.ip} ${i.note}` : i.ip).join('\n'), ports: p, nodes: nodes().length, mine: visitorIp(visitor, own(), nodes()) };
    },
    async save(body) {
      const { items, bad } = parseList(body.list);
      if (bad.length) return { error: 'Не похоже на адрес: ' + bad[0] };
      const on = !!body.on;
      if (on && !items.length && !nodes().length) return { error: 'Добавьте хотя бы один адрес: иначе вход закроется для всех' };
      const before = [get('guard_on'), get('guard_ips')];
      set('guard_on', on ? '1' : '0'); set('guard_ips', items.map((i) => i.note ? `${i.ip} ${i.note}` : i.ip).join('\n'));
      const r = await apply(true);
      if (!r.ok) { set('guard_on', before[0] || '0'); set('guard_ips', before[1] || ''); return { error: r.error } }
      return { ok: true };
    },
  };
}
