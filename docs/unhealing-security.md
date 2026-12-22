# UNHEALING security foundation

This adds one new top-level slash command to the existing TitanBot-based codebase. Existing commands, database schemas, hosting settings and upstream credits remain unchanged.

## Start here

After the updated bot is deployed and Discord has registered its commands:

- `/unhealing dashboard` — command center.
- `/unhealing ping` — gateway latency.
- `/unhealing commands category:Moderation` — browse loaded commands.
- `/unhealing security` — security state and permission checks (administrator only).
- `/unhealing configure channel:#private-staff mode:Alerts only (recommended first)` — enable monitoring. The mode is optional and defaults to alerts only.
- `/unhealing incidents` — latest recorded alert (administrator only).
- `/unhealing disable` — turn monitoring off (administrator only).

Create a private text channel hidden from @everyone. Review other roles with access. Give the bot View Channel and Send Messages there. View Audit Log is needed for audit events; Manage Messages in individual channels is needed only for optional spam removal. No broad Administrator permission for the bot is required by this feature.

## What is monitored

- Join bursts: 8 joins within 15 seconds. Alerts only.
- Administrative audit bursts: 4 monitored actions by one executor within 20 seconds. Monitored actions include channel/role creation and deletion, bans, bot additions, and webhook creation/deletion. Alerts only. The bot's own audit entries are excluded.
- User message bursts: 7 messages in 8 seconds, or 8 distinct user/role mentions in a message. Bot and webhook messages, the server owner, members with selected moderation permissions, and the alerts channel are excluded. Optional deletion removes only flagged messages when Discord allows it. Normal processing continues on failure.
- Alerts are limited to one per guild per category per minute. The last incident is stored for up to seven days. The staff channel holds delivered alert history. No raw message contents are stored by this new monitor.

## Limits and safety

Monitoring is off until explicitly enabled. Alert-only mode cannot prevent a raid or a nuke; the first destructive action may already have occurred. The module does not automatically ban, kick, time out, change roles, lock down a server, or restore deleted resources. It is not a replacement for sensible role hierarchy, Discord AutoMod, and verification. In-memory rate windows reset on restart and are not shared across replicas. A temporary database fallback loses settings on restart. Alerts may be delayed or missed during downtime, API errors, or changed channel permissions. Legitimate bursts can produce alerts; start with alerts-only mode. Avoid treating alerts as proof of malicious intent.

Run `node --test tests/unhealing-security.test.js` for policy tests. A live Discord server and the target Railway deployment are still required for end-to-end validation. Verify command registration, permissions, configuration persistence, and test alerts in a controlled server before enabling optional removal in production.
