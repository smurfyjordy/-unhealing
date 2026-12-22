import { Events } from 'discord.js';
import { monitorMemberJoin } from '../services/unhealingSecurity.js';

export default {
  name: Events.GuildMemberAdd,
  async execute(member) { await monitorMemberJoin(member); },
};
