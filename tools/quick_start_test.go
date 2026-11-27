package tools

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"alertkick-mcp/client"
	"alertkick-mcp/config"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestNormaliseSiteURL(t *testing.T) {
	ok := map[string]string{
		"example.com":                         "https://example.com",
		"  Example.COM/  ":                    "https://example.com",
		"https://example.com/":                "https://example.com",
		"HTTPS://Example.com:443/health":      "https://example.com/health",
		"http://example.com:80/":              "http://example.com",
		"http://example.com:8080/status?x=1":  "http://example.com:8080/status?x=1",
		"https://www.example.com./path/#frag": "https://www.example.com/path/",
		"shop.example.co.uk/Path":             "https://shop.example.co.uk/Path",
		"https://93.184.216.34/":              "https://93.184.216.34",
	}
	for in, want := range ok {
		got, err := normaliseSiteURL(in)
		if err != nil {
			t.Errorf("normaliseSiteURL(%q) error: %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("normaliseSiteURL(%q) = %q, want %q", in, got, want)
		}
	}
	bad := []string{
		"",
		"   ",
		"ftp://example.com",
		"https://user:pass@example.com",
		"localhost:3000",
		"http://127.0.0.1/",
		"http://192.168.0.10",
		"intranet",
		"printer.local",
		"https://exa mple.com",
		"https://",
	}
	for _, in := range bad {
		if got, err := normaliseSiteURL(in); err == nil {
			t.Errorf("normaliseSiteURL(%q) = %q, want error", in, got)
		}
	}
}

func TestURLMatchKeyIgnoresSchemeAndTrailingSlash(t *testing.T) {
	if a, b := urlMatchKey("http://Example.com/"), urlMatchKey("https://example.com"); a == "" || a != b {
		t.Errorf("keys differ: %q vs %q", a, b)
	}
	if a, b := urlMatchKey("https://example.com/a"), urlMatchKey("https://example.com"); a == b {
		t.Errorf("different paths must not match: %q", a)
	}
}

// monitorsPages serves GET /api/v1/monitors/all by page number, the way
// the api paginates (models.Paginated; offset is ignored).
func monitorsPages(t *testing.T, w http.ResponseWriter, r *http.Request, pages [][]map[string]any) {
	t.Helper()
	page, err := strconv.Atoi(r.URL.Query().Get("page"))
	if err != nil {
		t.Errorf("monitor lookup must send a page number, got %q", r.URL.RawQuery)
		page = 1
	}
	if r.URL.Query().Get("limit") == "" {
		t.Errorf("monitor lookup must send a limit")
	}
	results := []map[string]any{}
	if page >= 1 && page <= len(pages) {
		results = pages[page-1]
	}
	json.NewEncoder(w).Encode(map[string]any{
		"page": page, "pages": len(pages), "has_next": page < len(pages), "results": results,
	})
}

// fakeQuickStartAPI is an in-memory alertkick-api for quick_start_monitor:
// it serves the monitor list, records creates, answers monitor GETs from
// states, and serves the account default escalation policy.
type fakeQuickStartAPI struct {
	t        *testing.T
	pages    [][]map[string]any
	created  []map[string]any
	states   map[string]map[string]any // monitor uuid -> GET body
	gets     map[string]int            // monitor uuid -> GET count
	createFn func(payload map[string]any) (int, any)
	settings map[string]any
	policy   map[string]any
}

func newFakeQuickStartAPI(t *testing.T) *fakeQuickStartAPI {
	return &fakeQuickStartAPI{
		t:      t,
		pages:  [][]map[string]any{{}},
		states: map[string]map[string]any{},
		gets:   map[string]int{},
		settings: map[string]any{
			"default_escalation_policy_uuid": "pol1",
			"default_escalation_policy_name": "default",
		},
		// What auth_register.go CreateDefaultClientEscalationPolicy writes.
		policy: map[string]any{
			"uuid": "pol1", "display_name": "default", "enabled": true,
			"default_notifications": map[string]any{
				"on_trigger": map[string]any{"enabled": true, "channels": []string{"email"},
					"recipients": []map[string]string{{"type": "user", "value": "u1", "name": "Sandeep Sidhu"}}},
			},
			"escalation_levels": []map[string]any{{"action_type": "email", "entity": map[string]any{"email": "owner@example.com", "display_name": "Sandeep Sidhu"}}},
		},
	}
}

func (f *fakeQuickStartAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/api/v1/monitors/all":
		monitorsPages(f.t, w, r, f.pages)
	case r.Method == http.MethodPost && r.URL.Path == "/api/v1/monitors/create":
		var p map[string]any
		json.NewDecoder(r.Body).Decode(&p)
		if f.createFn != nil {
			if code, body := f.createFn(p); code != 0 {
				w.WriteHeader(code)
				json.NewEncoder(w).Encode(body)
				return
			}
		}
		f.created = append(f.created, p)
		uuid := "new" + strconv.Itoa(len(f.created))
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(map[string]any{"uuid": uuid, "display_name": p["display_name"], "message": "Monitor created successfully"})
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v1/monitors/"):
		uuid := strings.TrimPrefix(r.URL.Path, "/api/v1/monitors/")
		f.gets[uuid]++
		st, ok := f.states[uuid]
		if !ok {
			st = map[string]any{"uuid": uuid, "status": "pending"}
		}
		json.NewEncoder(w).Encode(st)
	case r.Method == http.MethodGet && r.URL.Path == "/api/v1/accounts/settings":
		json.NewEncoder(w).Encode(f.settings)
	case r.Method == http.MethodGet && r.URL.Path == "/api/v1/escalationpolicies/pol1":
		json.NewEncoder(w).Encode(f.policy)
	default:
		f.t.Errorf("unexpected call %s %s", r.Method, r.URL.String())
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *fakeQuickStartAPI) createdOfType(typ string) map[string]any {
	for _, p := range f.created {
		if p["monitor_type"] == typ {
			return p
		}
	}
	return nil
}

// fastQuickStartWait shrinks the first-result wait for tests.
func fastQuickStartWait(t *testing.T, budget time.Duration) {
	t.Helper()
	oldB, oldP := quickStartWaitBudget, quickStartPollEvery
	quickStartWaitBudget, quickStartPollEvery = budget, 5*time.Millisecond
	t.Cleanup(func() { quickStartWaitBudget, quickStartPollEvery = oldB, oldP })
}

func wantAll(t *testing.T, got string, wants ...string) {
	t.Helper()
	for _, s := range wants {
		if !strings.Contains(got, s) {
			t.Errorf("result lacks %q:\n%s", s, got)
		}
	}
}

func TestRegistrableDomainOf(t *testing.T) {
	cases := map[string]string{
		"https://www.example.com/x":   "example.com",
		"https://shop.example.co.uk":  "example.co.uk",
		"example.com":                 "example.com",
		"WWW.Example.COM.":            "example.com",
		"https://93.184.216.34/":      "",
		"https://app.alertkick.com/a": "alertkick.com",
	}
	for in, want := range cases {
		if got := registrableDomainOf(in); got != want {
			t.Errorf("registrableDomainOf(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestQuickStartCreatesUptimeSSLAndDomainAndReportsFirstResults(t *testing.T) {
	fastQuickStartWait(t, 2*time.Second)
	f := newFakeQuickStartAPI(t)
	f.pages = [][]map[string]any{{
		{"uuid": "dns1", "monitor_type": "dns", "url": "example.com"},
		{"uuid": "other", "monitor_type": "http", "url": "https://other.example.org/"},
	}}
	// First results become visible on the second poll.
	f.states["new1"] = map[string]any{"uuid": "new1", "status": "pending"}
	api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/monitors/new1" && f.gets["new1"] >= 1 {
			f.states["new1"] = map[string]any{
				"uuid": "new1", "status": "up", "last_checked_at": "2026-11-27T19:50:00Z",
				"last_status_code": 200, "last_response_time_ms": 182,
				"ssl_cert_days_remaining": 63, "ssl_cert_expiry_date": "2027-01-29T12:00:00Z",
			}
		}
		if r.URL.Path == "/api/v1/monitors/new2" {
			f.states["new2"] = map[string]any{
				"uuid": "new2", "status": "up", "last_checked_at": "2026-11-27T19:50:02Z",
				"domain_info": map[string]any{"domain": "example.com", "expiry_date": "2027-08-14T04:00:00Z", "days_remaining": 260},
			}
		}
		f.ServeHTTP(w, r)
	})
	res := callTool(t, api, true, "quick_start_monitor", map[string]any{"url": "www.Example.com/"})
	got := resultText(res)
	if res.IsError {
		t.Fatalf("unexpected error: %q", got)
	}
	if len(f.created) != 2 {
		t.Fatalf("created %d monitors, want 2 (uptime+SSL, domain): %v", len(f.created), f.created)
	}
	site := f.createdOfType("http")
	for k, v := range map[string]any{
		"url": "https://www.example.com", "http_method": "GET", "display_name": "www.example.com",
		"ssl_cert_monitoring": true, "ssl_cert_expiry_alert_days": float64(14), "check_interval_seconds": float64(300),
		"failure_threshold": float64(3), "expected_status_code": float64(200),
	} {
		if site[k] != v {
			t.Errorf("uptime payload[%s] = %v, want %v", k, site[k], v)
		}
	}
	if _, ok := site["escalation_policy_uuid"]; ok {
		t.Errorf("must leave escalation_policy_uuid unset so the api applies the account default")
	}
	dom := f.createdOfType("domain")
	for k, v := range map[string]any{"url": "example.com", "domain_expiry_alert_days": float64(30), "check_interval_seconds": float64(86400)} {
		if dom[k] != v {
			t.Errorf("domain payload[%s] = %v, want %v", k, dom[k], v)
		}
	}
	wantAll(t, got,
		"AlertKick is now watching https://www.example.com",
		"Website uptime: www.example.com (id new1), created",
		"SSL certificate: checked on the uptime monitor; alerts 14 days",
		"Domain expiry: example.com domain expiry (id new2), created",
		"Response time: 182 ms (HTTP 200, up)",
		"SSL certificate: 63 days left (expires 2027-01-29)",
		"Domain expiry: 2027-08-14 (260 days left)",
		"Alert emails: Sandeep Sidhu (their account email), owner@example.com (escalation), via the default escalation policy \"default\"",
		"https://acme.alertkick.test/monitors/new1",
		"https://acme.alertkick.test/monitors/new2",
	)
	if strings.Contains(got, "not reported yet") {
		t.Errorf("all results were available; nothing should be pending:\n%s", got)
	}
}

func TestQuickStartWithoutFirstResultsSaysPendingAndInventsNothing(t *testing.T) {
	fastQuickStartWait(t, 50*time.Millisecond)
	f := newFakeQuickStartAPI(t)
	res := callTool(t, f, true, "quick_start_monitor", map[string]any{"url": "example.com"})
	got := resultText(res)
	if res.IsError {
		t.Fatalf("unexpected error: %q", got)
	}
	wantAll(t, got,
		"Response time: first check not reported yet",
		"SSL certificate: days left not reported yet",
		"Domain expiry: not reported yet",
		"usually within a few minutes",
	)
	if strings.Contains(got, " ms") || strings.Contains(got, "days left)") {
		t.Errorf("result must not contain values the api did not report:\n%s", got)
	}
	if f.gets["new1"] < 2 {
		t.Errorf("expected the tool to poll for the first result, got %d GETs", f.gets["new1"])
	}
}

func TestQuickStartReturnsExistingMonitorsWithoutDuplicating(t *testing.T) {
	fastQuickStartWait(t, time.Second)
	f := newFakeQuickStartAPI(t)
	f.pages = [][]map[string]any{
		{{"uuid": "a1", "monitor_type": "http", "url": "https://example.com/blog"}},
		{
			{"uuid": "exist1", "display_name": "Main site", "monitor_type": "http", "url": "http://EXAMPLE.com/", "status": "up"},
			{"uuid": "dom1", "display_name": "example.com", "monitor_type": "domain", "url": "example.com"},
		},
	}
	f.states["exist1"] = map[string]any{"uuid": "exist1", "status": "up", "last_checked_at": "2026-11-27T19:00:00Z", "last_status_code": 200, "last_response_time_ms": 95}
	f.states["dom1"] = map[string]any{"uuid": "dom1", "domain_info": map[string]any{"expiry_date": "2027-03-01T00:00:00Z", "days_remaining": 94}}
	f.createFn = func(p map[string]any) (int, any) {
		t.Errorf("must not create when monitors exist: %v", p)
		return http.StatusInternalServerError, map[string]string{}
	}
	res := callTool(t, f, true, "quick_start_monitor", map[string]any{"url": "https://example.com"})
	got := resultText(res)
	if res.IsError {
		t.Fatalf("unexpected error: %q", got)
	}
	wantAll(t, got, "already monitored", "Main site (id exist1), already existed", "example.com (id dom1), already existed",
		"Response time: 95 ms", "Domain expiry: 2027-03-01 (94 days left)", "https://acme.alertkick.test/monitors/exist1")
}

func TestQuickStartCreatesOnlyTheMissingDomainMonitor(t *testing.T) {
	fastQuickStartWait(t, 20*time.Millisecond)
	f := newFakeQuickStartAPI(t)
	f.pages = [][]map[string]any{{{"uuid": "exist1", "monitor_type": "http", "url": "https://www.example.com"}}}
	res := callTool(t, f, true, "quick_start_monitor", map[string]any{"url": "https://www.example.com"})
	if res.IsError {
		t.Fatalf("unexpected error: %q", resultText(res))
	}
	if len(f.created) != 1 || f.createdOfType("domain") == nil || f.createdOfType("domain")["url"] != "example.com" {
		t.Fatalf("want exactly one domain monitor for example.com, got %v", f.created)
	}
}

func TestQuickStartSkipsDomainMonitorForIPAddress(t *testing.T) {
	fastQuickStartWait(t, 20*time.Millisecond)
	f := newFakeQuickStartAPI(t)
	res := callTool(t, f, true, "quick_start_monitor", map[string]any{"url": "https://93.184.216.34"})
	if res.IsError {
		t.Fatalf("unexpected error: %q", resultText(res))
	}
	if len(f.created) != 1 || f.createdOfType("domain") != nil {
		t.Fatalf("an IP has no domain to watch, got %v", f.created)
	}
	wantAll(t, resultText(res), "Domain expiry: skipped")
}

func TestQuickStartReportsMissingDefaultPolicy(t *testing.T) {
	fastQuickStartWait(t, 20*time.Millisecond)
	f := newFakeQuickStartAPI(t)
	f.settings = map[string]any{"default_escalation_policy_uuid": ""}
	res := callTool(t, f, true, "quick_start_monitor", map[string]any{"url": "example.com"})
	wantAll(t, resultText(res), "no default escalation policy", "will not notify anyone")
}

func TestQuickStartReadOnlyGrantExplainsWithoutCreating(t *testing.T) {
	f := newFakeQuickStartAPI(t)
	f.createFn = func(p map[string]any) (int, any) {
		t.Errorf("read-only grant must not attempt a write: %v", p)
		return http.StatusForbidden, map[string]string{}
	}
	res := callTool(t, f, false, "quick_start_monitor", map[string]any{"url": "example.com"})
	got := resultText(res)
	if !res.IsError {
		t.Fatalf("expected tool error, got %q", got)
	}
	wantAll(t, got, "read-only", "Reconnect AlertKick with write access", "https://example.com is not fully monitored yet")
}

func TestQuickStartReadOnlyGrantStillReturnsExistingMonitors(t *testing.T) {
	fastQuickStartWait(t, 20*time.Millisecond)
	f := newFakeQuickStartAPI(t)
	f.pages = [][]map[string]any{{
		{"uuid": "e9", "monitor_type": "http", "url": "https://example.com"},
		{"uuid": "d9", "monitor_type": "domain", "url": "example.com"},
	}}
	res := callTool(t, f, false, "quick_start_monitor", map[string]any{"url": "example.com"})
	if res.IsError || !strings.Contains(resultText(res), "already monitored") {
		t.Fatalf("read-only lookup should still report the existing monitors: %q", resultText(res))
	}
}

func TestQuickStartAPIForbiddenIsReportedAsReadOnly(t *testing.T) {
	f := newFakeQuickStartAPI(t)
	f.createFn = func(map[string]any) (int, any) {
		// What middlewares.EnforceMCPWriteScope answers.
		return http.StatusForbidden, map[string]string{"code": "403", "error": "Forbidden", "message": "This MCP connection was granted read-only access"}
	}
	res := callTool(t, f, true, "quick_start_monitor", map[string]any{"url": "example.com"})
	got := resultText(res)
	if !res.IsError || !strings.Contains(got, "read-only") || !strings.Contains(got, "Reconnect AlertKick with write access") {
		t.Fatalf("expected read-only message, got %q", got)
	}
	if strings.Contains(got, "API returned status") {
		t.Errorf("raw API error leaked: %q", got)
	}
}

func planLimitBody(code string) map[string]any {
	return map[string]any{
		"error":       code,
		"upgrade_url": "https://acme.alertkick.com/admin/plans",
		"message":     "Limit reached. Your plan allows 3. Please upgrade to add more.",
		"usage":       map[string]any{"current": 3, "limit": 3, "limit_reached": true, "unlimited": false},
	}
}

func TestQuickStartPlanLimit402ShowsUpgradeURL(t *testing.T) {
	for _, code := range []string{"alert_service_limit_reached", "monitor_limit_reached"} {
		t.Run(code, func(t *testing.T) {
			f := newFakeQuickStartAPI(t)
			f.createFn = func(map[string]any) (int, any) { return http.StatusPaymentRequired, planLimitBody(code) }
			res := callTool(t, f, true, "quick_start_monitor", map[string]any{"url": "example.com"})
			got := resultText(res)
			if !res.IsError {
				t.Fatalf("expected tool error, got %q", got)
			}
			wantAll(t, got, "Not created", "allows 3", "https://acme.alertkick.com/admin/plans")
			if strings.Contains(got, "API returned status 402") {
				t.Errorf("raw 402 leaked: %q", got)
			}
		})
	}
}

func TestQuickStartDomainPlanLimitKeepsUptimeMonitor(t *testing.T) {
	fastQuickStartWait(t, 20*time.Millisecond)
	f := newFakeQuickStartAPI(t)
	f.createFn = func(p map[string]any) (int, any) {
		if p["monitor_type"] == "domain" {
			return http.StatusPaymentRequired, planLimitBody("monitor_limit_reached")
		}
		return 0, nil
	}
	res := callTool(t, f, true, "quick_start_monitor", map[string]any{"url": "example.com"})
	got := resultText(res)
	if res.IsError {
		t.Fatalf("uptime monitor was created; the call should succeed with a note: %q", got)
	}
	wantAll(t, got, "Website uptime: example.com (id new1), created", "Domain expiry for example.com: not created", "https://acme.alertkick.com/admin/plans")
}

func TestQuickStartRejectsBadURLBeforeCallingAPI(t *testing.T) {
	api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("api must not be called for an invalid url: %s %s", r.Method, r.URL.Path)
	})
	res := callTool(t, api, true, "quick_start_monitor", map[string]any{"url": "localhost:3000"})
	if !res.IsError || !strings.Contains(resultText(res), "not reachable from the internet") {
		t.Fatalf("unexpected result: %q", resultText(res))
	}
}

func TestReadToolsKeepWorkingOnReadOnlyGrant(t *testing.T) {
	api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"results": []any{}})
	})
	res := callTool(t, api, false, "list_monitors", map[string]any{})
	if res.IsError {
		t.Fatalf("read tool failed on read-only grant: %q", resultText(res))
	}
}

func TestWriteToolMapsAPIForbiddenToReadOnly(t *testing.T) {
	api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		json.NewEncoder(w).Encode(map[string]string{"code": "403", "error": "Forbidden", "message": "This MCP connection was granted read-only access"})
	})
	res := callTool(t, api, true, "pause_monitor", map[string]any{"uuid": "abc"})
	if !res.IsError || !strings.Contains(resultText(res), "read-only") || strings.Contains(resultText(res), "API returned status") {
		t.Fatalf("expected friendly read-only message, got %q", resultText(res))
	}
}

func TestServerInstructionsAdvertiseQuickStart(t *testing.T) {
	cfg := &config.Config{InternalAPIURL: "http://unused", TenantDomain: "alertkick.test"}
	c := client.NewTenantClient(cfg, "test", "acme", "tok", true)
	s := mcp.NewServer(&mcp.Implementation{Name: "test", Version: "test"}, &mcp.ServerOptions{Instructions: ServerInstructions})
	RegisterAll(s, c)
	st, ct := mcp.NewInMemoryTransports()
	ctx := context.Background()
	if _, err := s.Connect(ctx, st, nil); err != nil {
		t.Fatal(err)
	}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "t", Version: "t"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	if got := cs.InitializeResult().Instructions; !strings.Contains(got, "quick_start_monitor") {
		t.Fatalf("initialize instructions do not mention quick_start_monitor: %q", got)
	}
	// Every tool the instructions name must exist.
	lt, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, tl := range lt.Tools {
		have[tl.Name] = true
	}
	for _, name := range []string{"quick_start_monitor", "list_monitors", "get_monitor", "create_https_monitor", "list_alerts", "get_alert", "acknowledge_alert", "resolve_alert", "list_incidents", "get_incident", "create_heartbeat", "add_server", "list_security_events", "create_change", "pause_monitor", "resume_monitor", "delete_monitor"} {
		if !strings.Contains(ServerInstructions, name) {
			t.Errorf("instructions no longer mention %s; update this list", name)
		}
		if !have[name] {
			t.Errorf("instructions mention %s but no such tool is registered", name)
		}
	}
}
