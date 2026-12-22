import { AuditLogEvent, ChannelType, PermissionFlagsBits } from 'discord.js';
import { logger } from '../utils/logger.js';
import {
  SECURITY_LIMITS as LIMITS,
  normalizeSecurityConfig,
  createWindowTracker,
  createCooldownGate,
  classifyMessage,
} from './unhealingSecurityEngine.js';

// Existing PostgreSQL wrapper supports temp:* keys with no expiry when TTL is omitted.
// No database schema or migration is changed. Memory fallback is explicitly temporary.
const configKey = guildId => `temp:unhealing:security:config:${guildId}`;
const incidentKey = guildId => `temp:unhealing:security:last:${guildId}`;
const CACHE_MS = 15_000;
const CACHE_MAX = 5_000;
const INCIDENT_TTL_SECONDS = 7 * 24 * 60 * 60;
const configCache = new Map();
const windows = createWindowTracker();
const alerts = createCooldownGate();

const monitoredAuditActions = new Set([
  AuditLogEvent.ChannelCreate, AuditLogEvent.ChannelDelete,
  AuditLogEvent.RoleCreate, AuditLogEvent.RoleDelete,
  AuditLogEvent.MemberBanAdd, AuditLogEvent.BotAdd,
  AuditLogEvent.WebhookCreate, AuditLogEvent.WebhookDelete,
].filter(Number.isInteger));

function putCache(guildId, entry) {
  configCache.delete(guildId);
  configCache.set(guildId, entry);
  while (configCache.size > CACHE_MAX) configCache.delete(configCache.keys().next().value);
}

export async function getSecurityConfig(client, guildId) {
  const cached = configCache.get(guildId);
  if (cached?.expires > Date.now()) return cached.promise;
  const promise = Promise.resolve().then(async () => {
    if (!client.db?.get) return normalizeSecurityConfig(null);
    return normalizeSecurityConfig(await client.db.get(configKey(guildId), null));
  }).catch(error => {
    logger.warn(`UNHEALING: could not load security configuration for ${guildId}`, error);
    return normalizeSecurityConfig(null);
  });
  putCache(guildId, { expires: Date.now() + CACHE_MS, promise });
  return promise;
}

export async function setSecurityConfig(client, guildId, raw) {
  const config = normalizeSecurityConfig(raw);
  if (!client.db?.set || !(await client.db.set(configKey(guildId), config))) {
    throw new Error('Security settings could not be saved');
  }
  putCache(guildId, { expires: Date.now() + CACHE_MS, promise: Promise.resolve(config) });
  windows.clearPrefix(`${guildId}:`);
  alerts.clearPrefix(`${guildId}:`);
  return config;
}

export function canSendSecurityAlerts(guild, channel) {
  if (!channel || channel.guildId !== guild.id || channel.type !== ChannelType.GuildText) return false;
  const me = guild.members.me;
  const everyone = channel.permissionsFor(guild.roles.everyone);
  const botPermissions = me && channel.permissionsFor(me);
  // Refuse public channels. Admins must also review which other roles have access.
  return Boolean(everyone && !everyone.has(PermissionFlagsBits.ViewChannel) &&
    botPermissions?.has([PermissionFlagsBits.ViewChannel, PermissionFlagsBits.SendMessages]));
}

export async function getLastSecurityIncident(client, guildId) {
  return client.db?.get ? client.db.get(incidentKey(guildId), null) : null;
}

const incidentLabels = {
  join_burst: 'Possible join raid',
  audit_burst: 'Possible destructive administrative activity',
  message_spam: 'Rapid-message spam',
  mention_spam: 'Mass mentions',
};

async function reportIncident(guild, config, details) {
  if (!alerts.claim(`${guild.id}:${details.kind}`, Date.now(), LIMITS.alertCooldownMs)) return;
  const incident = {
    kind: details.kind,
    count: details.count,
    actorId: details.actorId || null,
    channelId: details.channelId || null,
    action: details.action || 'alert only',
    createdAt: Date.now(),
  };
  // No message contents, tokens, or private user details are stored.
  try {
    if (!guild.client.db?.set || !(await guild.client.db.set(incidentKey(guild.id), incident, INCIDENT_TTL_SECONDS))) {
      logger.warn(`UNHEALING: incident storage unavailable for ${guild.id}`);
    }
  } catch (error) {
    logger.warn(`UNHEALING: incident storage failed for ${guild.id}`, error);
  }
  const label = incidentLabels[incident.kind] || 'Security signal';
  logger.warn(`UNHEALING: ${label} in guild ${guild.id}; count=${incident.count}; action=${incident.action}`);
  try {
    const channel = guild.channels.cache.get(config.channelId) || await guild.channels.fetch(config.channelId).catch(() => null);
    if (!canSendSecurityAlerts(guild, channel)) {
      logger.warn(`UNHEALING: security alerts channel unavailable or public in ${guild.id}`);
      return;
    }
    const lines = [
      `**UNHEALING SECURITY | ${label}**`,
      `Observed count: ${incident.count}`,
      incident.actorId ? `Account ID: \`${incident.actorId}\`` : null,
      incident.channelId ? `Channel ID: \`${incident.channelId}\`` : null,
      `Action: ${incident.action}`,
      'Review the context and audit log before taking moderation action.',
    ].filter(Boolean);
    await channel.send({ content: lines.join('\n'), allowedMentions: { parse: [] } });
  } catch (error) {
    logger.warn(`UNHEALING: could not deliver alert for ${guild.id}`, error);
  }
}

// Join detection is alert-only; it never blocks or automatically kicks a new member.
export async function monitorMemberJoin(member) {
  const guild = member.guild;
  const config = await getSecurityConfig(guild.client, guild.id);
  if (!config.enabled) return;
  const count = windows.record(`${guild.id}:joins`, Date.now(), LIMITS.joins.windowMs);
  if (count >= LIMITS.joins.count) await reportIncident(guild, config, { kind: 'join_burst', count });
}

// Audit events are attributed by Discord itself, not guessed from the last log entry.
// Detection is alert-only. It cannot restore a deleted channel or prevent the first action.
export async function monitorAuditEntry(entry, guild) {
  if (!guild || !entry?.executorId || !monitoredAuditActions.has(entry.action)) return;
  if (entry.executorId === guild.client.user?.id) return;
  const config = await getSecurityConfig(guild.client, guild.id);
  if (!config.enabled) return;
  const count = windows.record(`${guild.id}:audit:${entry.executorId}`, Date.now(), LIMITS.audit.windowMs);
  if (count >= LIMITS.audit.count) {
    await reportIncident(guild, config, { kind: 'audit_burst', count, actorId: entry.executorId });
  }
}

// Returns true only after a flagged message was successfully removed.
// Default is alert-only. Never auto-ban, kick, timeout, or strip roles.
export async function monitorMessage(message) {
  try {
    const guild = message.guild;
    if (!guild || message.author?.bot || message.webhookId || !message.member) return false;
    if (message.author.id === guild.ownerId) return false;
    const permissions = message.member.permissions;
    if (!permissions || [PermissionFlagsBits.Administrator, PermissionFlagsBits.ManageGuild, PermissionFlagsBits.ManageMessages, PermissionFlagsBits.ModerateMembers].some(flag => permissions.has(flag))) return false;
    const config = await getSecurityConfig(guild.client, guild.id);
    if (!config.enabled || message.channelId === config.channelId) return false;
    const count = windows.record(`${guild.id}:messages:${message.author.id}`, Date.now(), LIMITS.spam.windowMs);
    const mentionCount = (message.mentions?.users?.size || 0) + (message.mentions?.roles?.size || 0);
    const kind = classifyMessage({ messageCount: count, mentionCount });
    if (!kind) return false;
    let deleted = false;
    // Suspend automatic removal if the configured private alerts channel is unavailable.
    if (config.mode === 'delete' && message.deletable &&
        canSendSecurityAlerts(guild, guild.channels.cache.get(config.channelId))) {
      try {
        await message.delete();
        deleted = true;
      } catch (error) {
        logger.warn(`UNHEALING: could not remove flagged message in ${guild.id}`, error);
      }
    }
    await reportIncident(guild, config, {
      kind, count: kind === 'mention_spam' ? mentionCount : count,
      actorId: message.author.id, channelId: message.channelId,
      action: deleted ? 'flagged message removed' : 'alert only (message not removed)',
    });
    return deleted;
  } catch (error) {
    logger.warn('UNHEALING: message monitor failed; continuing normal message processing', error);
    return false;
  }
}
