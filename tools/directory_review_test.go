package tools

import (
	"encoding/json"
	"strings"
	"testing"

	"alertkick-mcp/client"
	"alertkick-mcp/config"
)

// ChatGPT's plugin review wants readOnlyHint, destructiveHint and
// openWorldHint written out as booleans on every tool, and destructiveHint
// true only for irreversible actions.
func TestEveryToolCarriesExplicitHintsAndOnlyDeletesAreDestructive(t *testing.T) {
	cs, ctx := firstRunSession(t)
	for tool, err := range cs.Tools(ctx, nil) {
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(tool.Annotations)
		var hints map[string]any
		_ = json.Unmarshal(raw, &hints)
		for _, k := range []string{"readOnlyHint", "destructiveHint", "openWorldHint"} {
			if _, ok := hints[k].(bool); !ok {
				t.Errorf("%s: %s is not an explicit boolean (annotations %s)", tool.Name, k, raw)
			}
		}
		isDelete := strings.HasPrefix(tool.Name, "delete_")
		if d, _ := hints["destructiveHint"].(bool); d != isDelete {
			t.Errorf("%s: destructiveHint=%v, want %v", tool.Name, d, isDelete)
		}
	}
}

func TestPricingURLIsThePublicSiteNotTheWorkspace(t *testing.T) {
	c := client.NewTenantClient(&config.Config{InternalAPIURL: "http://unused", TenantDomain: "alertkick.com"}, "test", "acme", "tok", false)
	if got := c.PricingURL(); got != "https://alertkick.com/pricing/" {
		t.Fatalf("PricingURL() = %q", got)
	}
}

// Assistant directories reject tools that promote upgrades or link to a
// page that starts one; plan-limit text must stay informational.
func TestPlanLimitMessagesDoNotPromoteUpgrades(t *testing.T) {
	c := client.NewTenantClient(&config.Config{InternalAPIURL: "http://unused", TenantDomain: "alertkick.test"}, "test", "acme", "tok", false)
	bodies := []string{
		`{"error":"subscription_required","message":"Please upgrade.","upgrade_url":"/admin/plans"}`,
		`{"error":"monitor_limit_reached","message":"Please upgrade to add more.","upgrade_url":"https://acme.alertkick.test/admin/plans","usage":{"current":3,"limit":3}}`,
		`{"error":"heartbeat_limit_reached","message":"Please upgrade to add more."}`,
		`{"error":"agent_limit_reached","message":"Please upgrade to add more.","usage":{"current":0,"limit":0}}`,
	}
	for _, b := range bodies {
		err := &client.APIError{Status: 402, Body: []byte(b)}
		msgs := []string{}
		if m, ok := planLimitGenericMessage(c, err); ok {
			msgs = append(msgs, m)
		}
		if m, ok := planLimitMessage(c, err, "servers"); ok {
			msgs = append(msgs, m)
		}
		if len(msgs) != 2 {
			t.Fatalf("body %s: expected both helpers to recognise the 402, got %d", b, len(msgs))
		}
		for _, m := range msgs {
			low := strings.ToLower(m)
			if strings.Contains(low, "upgrade") || strings.Contains(low, "/admin/plans") {
				t.Errorf("plan-limit message promotes an upgrade: %q", m)
			}
			if !strings.Contains(m, "https://alertkick.test/pricing/") {
				t.Errorf("plan-limit message lacks the plan details link: %q", m)
			}
		}
	}
}
