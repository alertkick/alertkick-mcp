package tools

// ServerInstructions is sent as the MCP initialize "instructions" field.
// Clients such as Claude show it to the model when the connector is first
// used, so it is the first-run guide: what AlertKick is, what the tool
// groups do, and the single fastest first step. Keep it short; every
// client pays for it in context on every conversation.
const ServerInstructions = `AlertKick is an all-in-one monitoring platform: website and API uptime, TLS certificate and domain expiry, DNS, TCP, mail posture and MCP-server monitors, cron-job heartbeats, Linux server agents with eBPF security detection, alerts, incidents, on-call escalation and change windows. This connection is scoped to one AlertKick workspace.

Fastest first step: if the user has no monitors yet or asks to get started, ask for their website URL and call quick_start_monitor with it. It creates an uptime monitor (plus TLS certificate expiry alerts for https), returns the existing monitor instead of a duplicate if the site is already watched, and gives a link to view it in AlertKick.

Tools:
- Monitors: list_monitors, get_monitor, quick_start_monitor, create_https_monitor and the other create_*_monitor tools, pause_monitor, resume_monitor, delete_monitor.
- Alerts and incidents: list_alerts, get_alert, acknowledge_alert, resolve_alert, list_incidents, get_incident.
- Heartbeats for cron jobs: create_heartbeat returns the ping command to add to the job.
- Servers: add_server returns a one-line agent install command (trial and paid plans).
- Security events and change management: list_security_events, create_change and its approve/start/complete steps.

Read tools always work. Tools that change anything need a connection with write access; if a tool reports the connection is read-only, tell the user to reconnect AlertKick and approve write access. If a create reports a plan limit, pass on the upgrade link it gives rather than retrying.`
