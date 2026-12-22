import test from 'node:test';
import assert from 'node:assert/strict';
import {
  SECURITY_LIMITS, normalizeSecurityConfig, createWindowTracker,
  createCooldownGate, classifyMessage,
} from '../src/services/unhealingSecurityEngine.js';

const id = '123456789012345678';
test('security is disabled by default and malformed settings cannot enable it', () => {
  assert.deepEqual(normalizeSecurityConfig(null), { enabled: false, channelId: null, mode: 'alerts' });
  assert.equal(normalizeSecurityConfig({ enabled: true, channelId: 'wrong' }).enabled, false);
  assert.equal(normalizeSecurityConfig({ enabled: 'true', channelId: id }).enabled, false);
  assert.equal(normalizeSecurityConfig({ enabled: true, channelId: id, mode: 'unknown' }).mode, 'alerts');
  assert.deepEqual(normalizeSecurityConfig({ enabled: true, channelId: id, mode: 'delete' }), { enabled: true, channelId: id, mode: 'delete' });
});
test('sliding window expires old observations at the boundary', () => {
  const t = createWindowTracker();
  assert.equal(t.record('g:u', 0, 1000), 1);
  assert.equal(t.record('g:u', 999, 1000), 2);
  assert.equal(t.record('g:u', 1000, 1000), 2);
  assert.equal(t.record('g:u', 2000, 1000), 1);
});
test('keys are isolated by guild and actor and reset per guild', () => {
  const t = createWindowTracker();
  t.record('g1:a', 10, 1000);
  t.record('g1:a', 20, 1000);
  t.record('g2:a', 10, 1000);
  assert.equal(t.record('g1:b', 20, 1000), 1);
  t.clearPrefix('g1:');
  assert.equal(t.record('g1:a', 30, 1000), 1);
  assert.equal(t.record('g2:a', 30, 1000), 2);
});
test('tracker evicts old keys and bounds observations per key', () => {
  const t = createWindowTracker({ maxKeys: 2, maxEvents: 3 });
  for (let i = 0; i < 10; i++) assert.ok(t.record('a', i, 1000) <= 3);
  t.record('b', 11, 1000);
  t.record('c', 12, 1000);
  assert.equal(t.size, 2);
  assert.equal(t.record('a', 13, 1000), 1);
  assert.throws(() => createWindowTracker({ maxKeys: 0 }), RangeError);
});
test('alerts are rate limited by category and guild', () => {
  const gate = createCooldownGate();
  assert.equal(gate.claim('g:join', 0, 1000), true);
  assert.equal(gate.claim('g:join', 999, 1000), false);
  assert.equal(gate.claim('g:audit', 999, 1000), true);
  assert.equal(gate.claim('other:join', 999, 1000), true);
  assert.equal(gate.claim('g:join', 1000, 1000), true);
  gate.clearPrefix('g:');
  assert.equal(gate.claim('g:join', 1001, 1000), true);
  assert.equal(gate.claim('other:join', 1001, 1000), false);
});
test('normal activity does not trigger spam classification', () => {
  assert.equal(classifyMessage({ messageCount: 6, mentionCount: 7 }), null);
  assert.equal(classifyMessage({ messageCount: SECURITY_LIMITS.spam.count, mentionCount: 0 }), 'message_spam');
  assert.equal(classifyMessage({ messageCount: 1, mentionCount: SECURITY_LIMITS.mentions }), 'mention_spam');
  assert.equal(classifyMessage({ messageCount: 8, mentionCount: 8 }), 'mention_spam');
});
