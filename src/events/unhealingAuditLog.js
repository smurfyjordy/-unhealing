import { Events } from 'discord.js';
import { monitorAuditEntry } from '../services/unhealingSecurity.js';

export default {
  name: Events.GuildAuditLogEntryCreate,
  async execute(entry, guild) { await monitorAuditEntry(entry, guild); },
};
