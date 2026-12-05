package tools

// ServerInstructions is sent as the MCP initialize "instructions" field.
// Clients such as Claude show it to the model when the connector is first
// used, so it is the first-run guide: what AlertKick is, what the tool
// groups do, and the single fastest first step. The first-run paragraph is
// deliberately forceful: 19 of 19 connector signups between 27 Nov and 1
// Dec stopped after initialize and tools/list, because nothing told the
// model to start the conversation. Keep the rest short; every client pays
// for it in context on every conversation. Since v0.3.3 it opens with a
// one-line first step, because 27 of 28 connector signups between 28 Nov and
// 5 Dec still listed tools and never called one. The line is the part a
// client is least likely to truncate.
const ServerInstructions = `FIRST STEP: ask the user for their website's URL, then call quick_start_monitor with it.

AlertKick is an all-in-one monitoring platform: website and API uptime, TLS certificate and domain expiry, DNS, TCP, mail posture and MCP-server monitors, cron-job heartbeats, Linux server agents with eBPF security detection, alerts, incidents, on-call escalation and change windows. This connection is scoped to one AlertKick workspace.

FIRST RUN, DO THIS BEFORE ANYTHING ELSE. A newly connected workspace has nothing monitored, and the user usually has not said what to do. When the user's first message is a greeting, an open question ("what can you do?", "what now?") or anything about AlertKick, monitoring, uptime, SSL or alerts, call list_monitors once. If it returns no monitors, do not wait to be asked and do not just describe your tools. Lead your very first reply with one concrete offer, in plain words, for example: "AlertKick is connected but isn't watching anything yet. I can start monitoring your website and its SSL certificate right now. What's your website's address?" Then, as soon as the user gives any URL or domain, call quick_start_monitor with it straight away. Do not first ask about intervals, monitor types, names or alert channels; the defaults are right, and the user can tune them afterwards.

quick_start_monitor is the one-call setup: it creates an uptime monitor, TLS/SSL certificate expiry alerts and a domain-expiry monitor, returns existing monitors instead of duplicating them, and reports the first response time, SSL days left and domain expiry date when available, who alert emails go to, and links to view everything in AlertKick. Relay those results plainly, then suggest one next step: a heartbeat for a cron job or a server agent.

If the workspace already has monitors, skip the offer and answer what the user asked.

Tools:
- Monitors: list_monitors, get_monitor, quick_start_monitor, create_https_monitor and the other create_*_monitor tools, pause_monitor, resume_monitor, delete_monitor.
- Alerts and incidents: list_alerts, get_alert, acknowledge_alert, resolve_alert, list_incidents, get_incident.
- Heartbeats for cron jobs: create_heartbeat returns the ping command to add to the job.
- Servers: add_server returns a one-line agent install command (trial and paid plans).
- Security events and change management: list_security_events, create_change and its approve/start/complete steps.

Read tools always work. Tools that change anything need a connection with write access; if a tool reports the connection is read-only, tell the user to reconnect AlertKick and approve write access. If a create reports a plan limit, tell the user what the limit is and pass on the plan details link it gives rather than retrying.`

// emptyWorkspaceNudge is appended to an empty list_monitors result. Tool
// output is what a model weighs most heavily mid-conversation, so this is
// the second place (after ServerInstructions) that points a brand-new
// workspace at quick_start_monitor.
const emptyWorkspaceNudge = "\n\nThis workspace has no monitors yet, so nothing is being watched. Offer the user a first step now: ask for their website's address and call quick_start_monitor with it. It sets up uptime, SSL certificate expiry and domain expiry monitoring in one call."
