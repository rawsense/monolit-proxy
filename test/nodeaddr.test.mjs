// Адрес ноды для подписок: нода называет его сама, адрес запроса годится только чужой и не частный.
// Зачем: с 1.11.3 агент ходит через туннель, отчёт приходит с адреса основного сервера — в подписки Reality и XHTTP
// через ноду попал адрес основного сервера, и подключения перестали работать (30.11.2026).
// Запуск: node --test --test-timeout=30000 --test-force-exit test/nodeaddr.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { nodeAddr, selfAddr } from '../server/nodes.mjs';

const own = new Set(['127.0.0.1', '::1', '203.0.113.7']);

test('отчёт через туннель: адрес запроса наш, берём названный нодой', () => {
  assert.equal(nodeAddr('198.51.100.20', '203.0.113.7', own), '198.51.100.20');
  assert.equal(nodeAddr('198.51.100.20', '127.0.0.1', own), '198.51.100.20');
});

test('старый агент адрес не называет: через туннель адрес ноды не трогаем, напрямую — по запросу', () => {
  assert.equal(nodeAddr(undefined, '203.0.113.7', own), '');
  assert.equal(nodeAddr('', '::ffff:198.51.100.20', own), '198.51.100.20');
});

test('нода за NAT называет частный адрес: верим адресу запроса, если он не наш', () => {
  assert.equal(nodeAddr('10.0.0.5', '198.51.100.20', own), '198.51.100.20');
  assert.equal(nodeAddr('10.0.0.5', '203.0.113.7', own), '');
});

test('адрес ноды, совпавший с адресом этого сервера, распознаётся: такое подключение не выдаётся', () => {
  assert.equal(selfAddr('203.0.113.7', own), true);
  assert.equal(selfAddr('198.51.100.20', own), false);
  assert.equal(selfAddr('', own), false);
});

test('мусор вместо адреса и запрос по HTTP/3 адрес не меняют', () => {
  assert.equal(nodeAddr('1.2.3.4; rm', 'h3', own), '');
  assert.equal(nodeAddr('999.1.1.1', '', own), '');
});
