import {
  SlashCommandBuilder, ChannelType, PermissionFlagsBits, MessageFlags, EmbedBuilder,
} from 'discord.js';
import { InteractionHelper } from '../../utils/interactionHelper.js';
import { logger } from '../../utils/logger.js';
import {
  getSecurityConfig, setSecurityConfig, canSendSecurityAlerts, getLastSecurityIncident,
} from '../../services/unhealingSecurity.js';
import { SECURITY_LIMITS as LIMITS } from '../../services/unhealingSecurityEngine.js';

const categories = [
  'Birthday', 'Community', 'Core', 'Economy', 'Fun', 'Giveaway', 'JoinToCreate',
  'Leveling', 'Logging', 'Moderation', 'Music', 'Reaction_roles', 'Search',
  'ServerStats', 'Ticket', 'Tools', 'Utility', 'Verification', 'Welcome',
];
const adminOnly = new Set(['security', 'configure', 'disable', 'incidents']);
const color = 0x222222;
const embed = (title, description) => new EmbedBuilder()
  .setTitle(`UNHEALING | ${title}`).setDescription(description).setColor(color);
const respond = (interaction, title, description) => InteractionHelper.safeEditReply(interaction, {
  embeds: [embed(title, description)], allowedMentions: { parse: [] },
});

function storageNote(client) {
  const status = client.db?.getStatus?.();
  if (!status?.initialized) return 'Database status unavailable.';
  return status.isDegraded ? 'Temporary memory storage: settings are lost on restart.' : 'Persistent database connected.';
}

export default {
  slashOnly: true,
  data: new SlashCommandBuilder()
    .setName('unhealing')
    .setDescription('UNHEALING command center and security settings')
    .setDMPermission(false)
    .addSubcommand(s => s.setName('dashboard').setDescription('Open the command center'))
    .addSubcommand(s => s.setName('ping').setDescription('Check bot connection latency'))
    .addSubcommand(s => s.setName('commands').setDescription('Browse loaded commands by category')
      .addStringOption(o => o.setName('category').setDescription('Choose a command category')
        .addChoices(...categories.map(value => ({ name: value.replaceAll('_', ' '), value })))))
    .addSubcommand(s => s.setName('security').setDescription('Administrator: inspect security settings and permissions'))
    .addSubcommand(s => s.setName('configure').setDescription('Administrator: enable security monitoring')
      .addChannelOption(o => o.setName('channel').setDescription('Private staff text channel for alerts')
        .addChannelTypes(ChannelType.GuildText).setRequired(true))
      .addStringOption(o => o.setName('mode').setDescription('Alert only or also remove flagged spam messages')
        .addChoices({ name: 'Alerts only (recommended first)', value: 'alerts' }, { name: 'Alerts + remove flagged spam', value: 'delete' })))
    .addSubcommand(s => s.setName('disable').setDescription('Administrator: disable security monitoring'))
    .addSubcommand(s => s.setName('incidents').setDescription('Administrator: view the latest recorded security alert')),

  async execute(interaction) {
    if (!(await InteractionHelper.safeDefer(interaction, { flags: MessageFlags.Ephemeral }))) return;
    const { client, guild } = interaction;
    try {
      if (!guild) return respond(interaction, 'Server required', 'Use this command inside a server.');
      const sub = interaction.options.getSubcommand();
      if (adminOnly.has(sub) && !interaction.memberPermissions?.has(PermissionFlagsBits.Administrator)) {
        return respond(interaction, 'Permission denied', 'Only server administrators can manage or inspect security monitoring.');
      }
      if (sub === 'ping') {
        const ping = client.ws?.ping;
        return respond(interaction, 'Connection', Number.isFinite(ping) && ping >= 0 ? `Gateway latency: **${Math.round(ping)} ms**` : 'Gateway latency is currently unavailable.');
      }
      if (sub === 'dashboard') {
        return respond(interaction, 'Command center', [
          `**${client.commands.size}** top-level commands loaded.`,
          '',
          '`/unhealing commands` — browse command categories',
          '`/unhealing ping` — check connection',
          '`/help` — existing interactive help',
          '`/configwizard` — server setup',
          '`/commands dashboard` — manage existing commands',
          '',
          '**Administrators:** `/unhealing security` · `/unhealing configure` · `/unhealing incidents` · `/unhealing disable`',
          'Security monitoring is opt-in. Join and audit monitoring are alert-only.',
        ].join('\n'));
      }
      if (sub === 'commands') {
        const selected = interaction.options.getString('category');
        const grouped = new Map();
        for (const command of client.commands.values()) {
          const name = command.data?.name;
          if (!name) continue;
          const category = command.category || 'Core';
          const names = grouped.get(category) || [];
          names.push(name);
          grouped.set(category, names);
        }
        if (selected) {
          const names = (grouped.get(selected) || []).sort();
          return respond(interaction, selected.replaceAll('_', ' '), names.length
            ? names.map(name => `\`/${name}\``).join(' · ') + '\n\nAvailability also depends on server settings and your permissions.'
            : 'No commands loaded in this category.');
        }
        return respond(interaction, 'Loaded command categories', [...grouped.entries()].sort(([a], [b]) => a.localeCompare(b))
          .map(([category, names]) => `**${category.replaceAll('_', ' ')}** — ${names.length}`).join('\n') + '\n\nChoose a category with `/unhealing commands category:`.');
      }
      if (sub === 'configure') {
        const channel = interaction.options.getChannel('channel', true);
        if (!canSendSecurityAlerts(guild, channel)) {
          return respond(interaction, 'Invalid alert channel', 'Choose a regular staff text channel hidden from @everyone. The bot needs View Channel and Send Messages there. Check access for other roles too.');
        }
        const mode = interaction.options.getString('mode') || 'alerts';
        const config = await setSecurityConfig(client, guild.id, { enabled: true, channelId: channel.id, mode });
        return respond(interaction, 'Monitoring enabled', [
          `Mode: **${config.mode === 'delete' ? 'Alerts + flagged spam removal' : 'Alerts only'}**`,
          `Alert channel: <#${channel.id}>`,
          'Join and audit alerts never automatically punish members or undo changes.',
          'The bot needs View Audit Log for administrative activity detection, and Manage Messages in each channel to remove flagged spam.',
          storageNote(client),
        ].join('\n'));
      }
      if (sub === 'disable') {
        await setSecurityConfig(client, guild.id, { enabled: false });
        return respond(interaction, 'Monitoring disabled', 'UNHEALING monitoring has been switched off. Existing moderation and other bot commands are unchanged.');
      }
      if (sub === 'incidents') {
        const incident = await getLastSecurityIncident(client, guild.id);
        if (!incident) return respond(interaction, 'Latest alert', 'No recent alert is stored. Only the latest alert is retained for up to seven days; the staff channel holds delivered alerts.');
        const timestamp = Math.floor(Number(incident.createdAt) / 1000);
        return respond(interaction, 'Latest alert', [
          `Type: ${String(incident.kind).replaceAll('_', ' ')}`,
          `Count: ${incident.count}`,
          `Action: ${incident.action}`,
          incident.actorId ? `Account ID: \`${incident.actorId}\`` : null,
          Number.isFinite(timestamp) ? `Time: <t:${timestamp}:R>` : null,
          'This is a detection signal, not proof of malicious activity.',
        ].filter(Boolean).join('\n'));
      }
      if (sub === 'security') {
        const config = await getSecurityConfig(client, guild.id);
        const me = guild.members.me;
        const channel = config.channelId ? guild.channels.cache.get(config.channelId) || await guild.channels.fetch(config.channelId).catch(() => null) : null;
        return respond(interaction, 'Security status', [
          `Monitoring: **${config.enabled ? 'Enabled' : 'Disabled'}**`,
          `Mode: ${config.mode === 'delete' ? 'Alerts + flagged spam removal' : 'Alerts only'}`,
          `Staff channel: ${channel ? `<#${channel.id}>` : 'Not configured or missing'}`,
          `Alert delivery: ${canSendSecurityAlerts(guild, channel) ? 'Channel permissions OK' : 'Unavailable'}`,
          `View Audit Log: ${me?.permissions.has(PermissionFlagsBits.ViewAuditLog) ? 'Granted' : 'Missing'}`,
          `Manage Messages (server level): ${me?.permissions.has(PermissionFlagsBits.ManageMessages) ? 'Granted; channel overrides still apply' : 'Not granted globally; check channel permissions'}`,
          '',
          `Join burst: ${LIMITS.joins.count} joins / ${LIMITS.joins.windowMs / 1000}s`,
          `Audit burst: ${LIMITS.audit.count} monitored actions by one actor / ${LIMITS.audit.windowMs / 1000}s`,
          `Spam: ${LIMITS.spam.count} messages / ${LIMITS.spam.windowMs / 1000}s or ${LIMITS.mentions} distinct user/role mentions`,
          'No automatic bans, role removal, server lockdown, or restoration.',
          storageNote(client),
        ].join('\n'));
      }
      return respond(interaction, 'Unknown option', 'Choose a listed subcommand.');
    } catch (error) {
      logger.error('UNHEALING command failed:', error);
      return respond(interaction, 'Request failed', 'The request could not be completed. Check the bot logs, database connection, and channel permissions.');
    }
  },
};
