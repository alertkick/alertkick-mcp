package tools

import (
	"alertkick-mcp/client"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// readOnlyMessage is what every write tool says when the connection cannot
// make changes, whether that is known up front (OAuth grant without the
// "write" scope) or only learned from an api 401/403.
const readOnlyMessage = "This AlertKick connection is read-only, so it can't make changes. Reconnect AlertKick with write access (remove the connector and add it again, approving write access; for the local binary, use an API key whose user can make changes). Read tools such as list_monitors and list_alerts still work."

// writeFailure is the error path for state-changing tools. It turns the
// api answers a person can act on into sentences (plan limit 402 with its
// upgrade link, read-only / permission 401/403) and keeps the raw error
// text for everything else.
func writeFailure(c *client.Client, action string, err error) (*mcp.CallToolResult, any, error) {
	if msg, ok := planLimitGenericMessage(c, err); ok {
		return errorResult(msg)
	}
	if msg, ok := accessDeniedMessage(err); ok {
		return errorResult(msg)
	}
	return errorResult(action + ": " + err.Error())
}

// accessDeniedMessage maps an api 401/403 to a clear explanation. The api
// answers 403 "This MCP connection was granted read-only access" when a
// token without the write scope attempts an unsafe method
// (middlewares.EnforceMCPWriteScope); a 403 carrying verification_required
// is a different problem (unverified account) and says so.
func accessDeniedMessage(err error) (string, bool) {
	var apiErr *client.APIError
	if !errors.As(err, &apiErr) {
		return "", false
	}
	if apiErr.Status != http.StatusUnauthorized && apiErr.Status != http.StatusForbidden {
		return "", false
	}
	var body struct {
		Message              string `json:"message"`
		VerificationRequired bool   `json:"verification_required"`
	}
	_ = json.Unmarshal(apiErr.Body, &body)
	switch {
	case body.VerificationRequired:
		msg := "AlertKick needs this account to finish verification before it can make changes."
		if body.Message != "" {
			msg += " AlertKick said: " + body.Message
		}
		return msg, true
	case apiErr.Status == http.StatusUnauthorized:
		return "AlertKick did not accept this connection's credentials for that change (HTTP 401). The connection may have expired or been revoked, or it may be read-only. Reconnect AlertKick with write access and try again.", true
	}
	msg := readOnlyMessage
	if body.Message != "" && !strings.Contains(strings.ToLower(body.Message), "read-only") {
		msg += " (AlertKick said: " + body.Message + ")"
	}
	return msg, true
}

// planLimitGenericMessage is planLimitMessage for any create: it names the
// resource from the api's error code instead of assuming servers. ok is
// false for anything that is not a plan-limit 402.
func planLimitGenericMessage(c *client.Client, err error) (string, bool) {
	pl, ok := client.AsPlanLimit(err)
	if !ok {
		return "", false
	}
	upgrade := pl.UpgradeURL
	switch {
	case upgrade == "":
		upgrade = c.PublicUIBaseURL() + "/admin/plans"
	case strings.HasPrefix(upgrade, "/"):
		upgrade = c.PublicUIBaseURL() + upgrade
	}
	resource := "items of this kind"
	switch pl.Error {
	case "subscription_required":
		return "This workspace has not chosen a plan yet, so nothing can be created. Pick a plan (the trial is free for 30 days): " + upgrade, true
	case "monitor_limit_reached":
		resource = "monitors"
	case "alert_service_limit_reached":
		resource = "alert sources"
	case "heartbeat_limit_reached":
		resource = "heartbeats"
	case "agent_limit_reached":
		resource = "servers"
	}
	if pl.Usage != nil && !pl.Usage.Unlimited {
		return fmt.Sprintf("Not created: the workspace's current plan allows %d %s and %d are in use. Upgrade to add more: %s", pl.Usage.Limit, resource, pl.Usage.Current, upgrade), true
	}
	msg := strings.TrimSpace(pl.Message)
	if msg == "" {
		msg = "the workspace's plan limit is reached."
	}
	return "Not created: " + msg + " Upgrade: " + upgrade, true
}
