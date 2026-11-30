// Прямой вход по UDP только с названных адресов: разбор списка, команда помощнику, адрес посетителя.
// Запуск: node --test --test-timeout=30000 --test-force-exit test/guard.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { validIp, parseList, guardCmd, visitorIp, createGuard } from '../server/guard.mjs';

test('адреса и подсети: мусор и слишком широкие подсети не проходят', () => {
  for (const ok of ['198.51.100.20', '198.51.100.0/24', '10.0.0.0/8']) assert.equal(validIp(ok), true, ok);
  for (const bad of ['', '1.2.3', '999.1.1.1', '1.2.3.4/33', '0.0.0.0/0', '1.2.3.4; rm -rf /', 'дом']) assert.equal(validIp(bad), false, bad);
});

test('список: адрес с пометкой, повторы убираются, плохие строки возвращаются', () => {
  const r = parseList('198.51.100.20 дом\n\n198.51.100.20\n203.0.113.0/24\nмой адрес\n');
  assert.deepEqual(r.items, [{ ip: '198.51.100.20', note: 'дом' }, { ip: '203.0.113.0/24', note: '' }]);
  assert.deepEqual(r.bad, ['мой адрес']);
});

test('команда помощнику: порты и адреса списка вместе с нодами', () => {
  assert.equal(guardCmd({ on: true, ips: ['198.51.100.20'], nodes: ['203.0.113.9', '198.51.100.20'], ports: [443, 49850, 443] }), 'guard 443,49850 198.51.100.20,203.0.113.9');
});

test('выключено, нет входов по UDP или некого пускать — правила снимаются', () => {
  assert.equal(guardCmd({ on: false, ips: ['198.51.100.20'], ports: [443] }), 'guard off');
  assert.equal(guardCmd({ on: true, ips: ['198.51.100.20'], ports: [] }), 'guard off');
  assert.equal(guardCmd({ on: true, ips: [], nodes: [], ports: [443] }), 'guard off');
});

test('адрес посетителя: вход через VPN (адрес сервера или ноды) и частные адреса в список не предлагаются', () => {
  const own = new Set(['203.0.113.7']), nodes = ['203.0.113.9'];
  assert.equal(visitorIp('::ffff:198.51.100.20', own, nodes), '198.51.100.20');
  for (const ip of ['203.0.113.7', '203.0.113.9', '10.0.0.5', '127.0.0.1', 'h3', '']) assert.equal(visitorIp(ip, own, nodes), '', ip);
});

function setup(agentCode = 0) {
  const st = {}, calls = [];
  const g = createGuard({ get: (k) => st[k], set: (k, v) => { st[k] = v }, agent: async (c) => { calls.push(c); return { code: agentCode, out: agentCode ? 'iptables: нет таблицы raw' : '' } },
    ports: () => [443, 49850], nodes: () => ['203.0.113.9'], own: () => new Set(['203.0.113.7']) });
  return { g, st, calls };
}

test('сохранение ставит правила; помощник отказал — настройка возвращается как была', async () => {
  const a = setup();
  assert.deepEqual(await a.g.save({ on: true, list: '198.51.100.20 дом' }), { ok: true });
  assert.deepEqual(a.calls, ['guard 443,49850 198.51.100.20,203.0.113.9']);
  assert.equal(a.g.state('198.51.100.20').on, true);
  const b = setup(1);
  const r = await b.g.save({ on: true, list: '198.51.100.20' });
  assert.match(r.error, /raw/);
  assert.equal(b.g.state('').on, false);
});

test('плохая строка в списке не сохраняется молча', async () => {
  const a = setup();
  assert.match((await a.g.save({ on: true, list: '198.51.100.20\nдом' })).error, /дом/);
  assert.deepEqual(a.calls, []);
});

test('повторное применение без изменений помощника не дёргает', async () => {
  const a = setup();
  await a.g.save({ on: true, list: '198.51.100.20' });
  await a.g.apply(); await a.g.apply();
  assert.equal(a.calls.length, 1);
});
