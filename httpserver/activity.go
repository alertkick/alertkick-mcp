package httpserver

import (
	"context"
	"log"
	"sync"
	"time"

	"alertkick-mcp/client"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Funnel milestones reported to the api (POST /api/v1/mcp/activity). The
// api keeps the first timestamp of each per workspace, next to the first
// OAuth grant, so "approved -> first discover -> first tools/call" can be
// measured per tenant and the onboarding nudge email knows who never
// called a tool.
const (
	activityDiscover = "discover"
	activityToolCall = "tool_call"
)

// activityRetryAfter is how long a failed report waits before the next
// request may try again (an api without the endpoint answers 404).
const activityRetryAfter = 10 * time.Minute

// reported holds, per "tenant|event", either a done marker or the time
// after which a failed report may be retried. One process reports each
// milestone at most once; other replicas may report it again, which the
// api ignores.
var (
	reportedMu sync.Mutex
	reported   = map[string]time.Time{}
)

// reportActivity is swapped in tests.
var reportActivity = func(c *client.Client, event string) error { return c.ReportActivity(event) }

// activityEvent maps an MCP method to a funnel milestone. initialize is the
// stateful handshake older clients still send instead of server/discover.
func activityEvent(method string) string {
	switch method {
	case "server/discover", "initialize":
		return activityDiscover
	case "tools/call":
		return activityToolCall
	}
	return ""
}

// activityReporter is a receiving middleware that reports the first
// discover and the first tools/call of each tenant, in the background, so
// it never slows the MCP response.
func activityReporter(claims *AccessClaims, c *client.Client) mcp.Middleware {
	return func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			res, err := next(ctx, method, req)
			if ev := activityEvent(method); ev != "" && err == nil && claims != nil && claims.Subdomain != "" && c != nil {
				reportOnce(claims.Subdomain, ev, c)
			}
			return res, err
		}
	}
}

// done is a sentinel far in the future: never retry.
var done = time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)

func reportOnce(tenant, event string, c *client.Client) {
	key := tenant + "|" + event
	now := time.Now()
	reportedMu.Lock()
	if until, ok := reported[key]; ok && now.Before(until) {
		reportedMu.Unlock()
		return
	}
	reported[key] = done // claim: concurrent requests do not report twice
	reportedMu.Unlock()

	go func() {
		err := reportActivity(c, event)
		if err == nil {
			return
		}
		reportedMu.Lock()
		reported[key] = time.Now().Add(activityRetryAfter)
		reportedMu.Unlock()
		log.Printf("activity report %s for %s failed: %v", event, tenant, err)
	}()
}
