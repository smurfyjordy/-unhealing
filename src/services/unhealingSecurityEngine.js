// Pure, dependency-free security policy; no Discord API calls here.
export const SECURITY_LIMITS = Object.freeze({
  joins: Object.freeze({ count: 8, windowMs: 15_000 }),
  audit: Object.freeze({ count: 4, windowMs: 20_000 }),
  spam: Object.freeze({ count: 7, windowMs: 8_000 }),
  mentions: 8,
  alertCooldownMs: 60_000,
});

export function normalizeSecurityConfig(raw) {
  const channelId = typeof raw?.channelId === 'string' && /^\d{17,20}$/.test(raw.channelId)
    ? raw.channelId : null;
  return {
    enabled: raw?.enabled === true && channelId !== null,
    channelId,
    mode: raw?.mode === 'delete' ? 'delete' : 'alerts',
  };
}

function trimMap(map, maxKeys) {
  while (map.size > maxKeys) map.delete(map.keys().next().value);
}

// A bounded sliding window, with oldest recently used keys evicted first.
export function createWindowTracker({ maxKeys = 10_000, maxEvents = 40 } = {}) {
  if (!Number.isInteger(maxKeys) || maxKeys < 1 || !Number.isInteger(maxEvents) || maxEvents < 1) {
    throw new RangeError('Tracker bounds must be positive integers');
  }
  const entries = new Map();
  return {
    record(key, now, windowMs) {
      const previous = entries.get(key) || [];
      const cutoff = now - windowMs;
      const events = previous.filter(t => t > cutoff && t <= now);
      events.push(now);
      if (events.length > maxEvents) events.splice(0, events.length - maxEvents);
      entries.delete(key);
      entries.set(key, events);
      trimMap(entries, maxKeys);
      return events.length;
    },
    clearPrefix(prefix) {
      for (const key of entries.keys()) if (key.startsWith(prefix)) entries.delete(key);
    },
    get size() { return entries.size; },
  };
}

export function createCooldownGate({ maxKeys = 10_000 } = {}) {
  if (!Number.isInteger(maxKeys) || maxKeys < 1) throw new RangeError('Invalid gate bound');
  const entries = new Map();
  return {
    claim(key, now, cooldownMs) {
      const expiry = entries.get(key);
      if (expiry !== undefined && now < expiry) return false;
      entries.delete(key);
      entries.set(key, now + cooldownMs);
      trimMap(entries, maxKeys);
      return true;
    },
    clearPrefix(prefix) {
      for (const key of entries.keys()) if (key.startsWith(prefix)) entries.delete(key);
    },
  };
}

export function classifyMessage({ messageCount, mentionCount }) {
  if (mentionCount >= SECURITY_LIMITS.mentions) return 'mention_spam';
  if (messageCount >= SECURITY_LIMITS.spam.count) return 'message_spam';
  return null;
}
