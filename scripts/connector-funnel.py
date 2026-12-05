#!/usr/bin/env python3
"""Connector signup funnel, read-only, from VictoriaLogs.

For the most recent N workspaces that connected an MCP client (default:
Claude), prints per tenant: consent approved, first OAuth grant, first
server/discover, first tools/call, first quick_start_monitor, prompt_get
count, and the onboarding nudge (sent / skipped + reason), plus a summary
with the approved -> first tools/call conversion and median minutes.

Read-only: it only runs LogsQL queries over `ssh lime.ssidhu.io` against
VictoriaLogs (http://10.250.0.1:9428, 30-day retention). No database, no
credentials, no writes. Usernames/emails are never printed.

  python3 scripts/connector-funnel.py                # last 20 Claude signups, 30 days
  python3 scripts/connector-funnel.py --last 50 --days 14
  python3 scripts/connector-funnel.py --client all   # any MCP client
  python3 scripts/connector-funnel.py --json         # machine-readable

Sources (all already logged in prod unless noted):
  api  "oauthsrv: grant created"      first OAuth grant (api >= v5.0.7)
  api  POST .../approve on <tenant>    consent approved
  mcp  rpc_method server/discover|initialize   (mcp >= v0.3.2)
  mcp  msg tool_call (tool=...)        every tools/call
  mcp  msg prompt_get                  (mcp >= v0.3.3)
  api  event onboarding_nudge_sent / onboarding_nudge_skipped  (api with the nudge)
"""
import argparse
import json
import re
import shlex
import statistics
import subprocess
import sys
from datetime import datetime

SSH_HOST = "lime.ssidhu.io"
VLOGS = "http://10.250.0.1:9428/select/logsql/query"
EXCLUDED_IPS = {"80.6.38.150"}  # Sandeep's own testing
CLAUDE_WEB = "https://claude.ai/oauth/mcp-oauth-client-metadata"


def query(q):
    cmd = "curl -s -m 120 %s --data-urlencode %s" % (VLOGS, shlex.quote("query=" + q))
    out = subprocess.run(["ssh", "-o", "BatchMode=yes", SSH_HOST, cmd],
                         capture_output=True, text=True, timeout=180)
    if out.returncode != 0:
        sys.exit("query failed: " + out.stderr.strip())
    rows = []
    for line in out.stdout.splitlines():
        line = line.strip()
        if line:
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return rows


def ts(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00")[:26] + ("+00:00" if "+" not in s[19:] else ""))


def kv(msg, key):
    m = re.search(r'\b%s=("([^"]*)"|(\S+))' % re.escape(key), msg)
    if not m:
        return ""
    return m.group(2) if m.group(2) is not None else m.group(3)


def first(store, tenant, t):
    if tenant and (tenant not in store or t < store[tenant]):
        store[tenant] = t


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--last", type=int, default=20, help="number of most recent connected workspaces (default 20)")
    ap.add_argument("--days", type=int, default=30, help="lookback in days, max 30 (log retention)")
    ap.add_argument("--client", default="claude", choices=["claude", "all"], help="claude = claude.ai web/desktop/mobile only")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    win = "_time:%dd" % min(max(a.days, 1), 30)

    # First OAuth grant per tenant (text log line from the api).
    grants, client = {}, {}
    for r in query('container:api %s "oauthsrv: grant created"' % win):
        msg = r.get("_msg", "")
        sub, cid = kv(msg, "subdomain"), kv(msg, "client_id")
        if not sub or (a.client == "claude" and cid != CLAUDE_WEB):
            continue
        t = ts(r["_time"])
        if sub not in grants or t < grants[sub]:
            grants[sub], client[sub] = t, kv(msg, "client_name") or cid
    if not grants:
        print("no connector grants in the window")
        return

    # Consent approvals (tenant host), dropping excluded IPs.
    approved, excluded = {}, set()
    for r in query('container:api %s request_url:~"/oauth/authorize-requests/.*/approve$" method:POST' % win):
        host = r.get("host", "")
        sub = host.split(".")[0] if host.count(".") >= 2 else ""
        if r.get("client_ip") in EXCLUDED_IPS:
            excluded.add(sub)
            continue
        first(approved, sub, ts(r["_time"]))

    tenants = sorted((s for s in grants if s not in excluded), key=lambda s: grants[s], reverse=True)[: a.last]
    if not tenants:
        print("no tenants left after exclusions")
        return
    tin = "tenant:in(%s)" % ",".join(tenants)

    discover, toolcall, quick, calls, prompts = {}, {}, {}, {}, {}
    for r in query('container:mcp %s %s rpc_method:in("server/discover","initialize") | stats by (tenant) min(_time) t' % (win, tin)):
        discover[r["tenant"]] = ts(r["t"])
    for r in query('container:mcp %s %s _msg:tool_call | stats by (tenant) min(_time) t, count() c' % (win, tin)):
        toolcall[r["tenant"]], calls[r["tenant"]] = ts(r["t"]), int(r["c"])
    for r in query('container:mcp %s %s _msg:tool_call tool:quick_start_monitor | stats by (tenant) min(_time) t' % (win, tin)):
        quick[r["tenant"]] = ts(r["t"])
    for r in query('container:mcp %s %s _msg:prompt_get | stats by (tenant) count() c' % (win, tin)):
        prompts[r["tenant"]] = int(r["c"])

    nudge = {}
    for r in query('container:api %s ("onboarding_nudge_sent" OR "onboarding_nudge_skipped")' % win):
        line = json.dumps(r)
        sub = r.get("subdomain") or (re.search(r'subdomain[\\"=:]+([a-z0-9-]+)', line) or [None, ""])[1]
        if sub not in tenants:
            continue
        if "onboarding_nudge_sent" in line:
            nudge[sub] = "sent " + r["_time"][5:16].replace("T", " ")
        elif sub not in nudge:
            reason = r.get("reason") or (re.search(r'reason[\\"=:]+([a-z_]+)', line) or [None, "?"])[1]
            nudge[sub] = "skipped:" + reason

    def mins(t0, t1):
        return round((t1 - t0).total_seconds() / 60, 1) if t0 and t1 else None

    rows = []
    for s in tenants:
        start = approved.get(s, grants[s])
        rows.append({
            "tenant": s, "client": client[s],
            "approved": approved.get(s), "grant": grants[s], "first_discover": discover.get(s),
            "first_tool_call": toolcall.get(s), "first_quick_start": quick.get(s),
            "tool_calls": calls.get(s, 0), "prompt_gets": prompts.get(s, 0),
            "nudge": nudge.get(s, ""),
            "min_to_first_tool_call": mins(start, toolcall.get(s)),
        })

    n = len(rows)
    conv = [r for r in rows if r["first_tool_call"]]
    med = statistics.median([r["min_to_first_tool_call"] for r in conv]) if conv else None
    summary = {
        "tenants": n, "discovered": sum(1 for r in rows if r["first_discover"]),
        "called_a_tool": len(conv), "ran_quick_start": sum(1 for r in rows if r["first_quick_start"]),
        "nudged": sum(1 for r in rows if r["nudge"].startswith("sent")),
        "median_min_approved_to_first_tool_call": med,
    }
    if a.json:
        print(json.dumps({"summary": summary, "rows": rows}, default=str, indent=1))
        return

    f = lambda t: t.strftime("%m-%d %H:%M") if t else "-"
    print("Times UTC. %d most recent %s connections in the last %s (excluding %s)." % (n, a.client, win[6:], ", ".join(EXCLUDED_IPS)))
    print("%-16s %-8s %-11s %-11s %-11s %-11s %-11s %5s %3s %-22s %s" % (
        "tenant", "client", "approved", "grant", "discover", "1st call", "quickstart", "calls", "pg", "nudge", "min->call"))
    for r in rows:
        print("%-16s %-8s %-11s %-11s %-11s %-11s %-11s %5d %3d %-22s %s" % (
            r["tenant"][:16], r["client"][:8], f(r["approved"]), f(r["grant"]), f(r["first_discover"]),
            f(r["first_tool_call"]), f(r["first_quick_start"]), r["tool_calls"], r["prompt_gets"],
            r["nudge"][:22] or "-", r["min_to_first_tool_call"] if r["min_to_first_tool_call"] is not None else "-"))
    print()
    print("discovered %(discovered)d/%(tenants)d, called a tool %(called_a_tool)d/%(tenants)d, "
          "ran quick_start_monitor %(ran_quick_start)d/%(tenants)d, nudged %(nudged)d, "
          "median minutes approved->first tools/call: %(median_min_approved_to_first_tool_call)s" % summary)


if __name__ == "__main__":
    main()
