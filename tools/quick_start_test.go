package tools

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"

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

func TestQuickStartCreatesMonitorWithSSL(t *testing.T) {
	var created map[string]any
	api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method + " " + r.URL.Path {
		case "GET /api/v1/monitors/all":
			monitorsPages(t, w, r, [][]map[string]any{{
				{"uuid": "dns1", "monitor_type": "dns", "url": "example.com"},
				{"uuid": "other", "monitor_type": "http", "url": "https://other.example.com/"},
			}})
		case "POST /api/v1/monitors/create":
			json.NewDecoder(r.Body).Decode(&created)
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(map[string]any{"uuid": "m1abc", "display_name": "example.com", "label": "M-1", "message": "Monitor created successfully"})
		default:
			t.Errorf("unexpected call %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	})
	res := callTool(t, api, true, "quick_start_monitor", map[string]any{"url": "Example.com/"})
	if res.IsError {
		t.Fatalf("unexpected error: %q", resultText(res))
	}
	if created == nil {
		t.Fatal("monitor was not created")
	}
	want := map[string]any{
		"url": "https://example.com", "monitor_type": "http", "http_method": "GET", "display_name": "example.com",
		"ssl_cert_monitoring": true, "ssl_cert_expiry_alert_days": float64(14), "check_interval_seconds": float64(300),
		"failure_threshold": float64(3), "expected_status_code": float64(200),
	}
	for k, v := range want {
		if created[k] != v {
			t.Errorf("payload[%s] = %v, want %v", k, created[k], v)
		}
	}
	got := resultText(res)
	for _, s := range []string{"Created an uptime monitor for https://example.com", "id m1abc", "TLS certificate: alerts 14 days", "https://acme.alertkick.test/monitors/m1abc"} {
		if !strings.Contains(got, s) {
			t.Errorf("result lacks %q:\n%s", s, got)
		}
	}
}

func TestQuickStartReturnsExistingMonitor(t *testing.T) {
	api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && r.URL.Path == "/api/v1/monitors/all" {
			monitorsPages(t, w, r, [][]map[string]any{
				{{"uuid": "a1", "monitor_type": "http", "url": "https://example.com/blog"}},
				{{"uuid": "exist1", "display_name": "Main site", "monitor_type": "http", "url": "http://EXAMPLE.com/", "status": "up", "ssl_cert_monitoring": false}},
			})
			return
		}
		t.Errorf("must not create when a monitor exists: %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusInternalServerError)
	})
	res := callTool(t, api, true, "quick_start_monitor", map[string]any{"url": "https://example.com"})
	if res.IsError {
		t.Fatalf("unexpected error: %q", resultText(res))
	}
	got := resultText(res)
	for _, s := range []string{"already monitored", "Main site (id exist1)", "Status: up", "https://acme.alertkick.test/monitors/exist1"} {
		if !strings.Contains(got, s) {
			t.Errorf("result lacks %q:\n%s", s, got)
		}
	}
}

func TestQuickStartReadOnlyGrantExplainsWithoutCreating(t *testing.T) {
	api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && r.URL.Path == "/api/v1/monitors/all" {
			monitorsPages(t, w, r, [][]map[string]any{{}})
			return
		}
		t.Errorf("read-only grant must not attempt a write: %s %s", r.Method, r.URL.Path)
	})
	res := callTool(t, api, false, "quick_start_monitor", map[string]any{"url": "example.com"})
	if !res.IsError {
		t.Fatalf("expected tool error, got %q", resultText(res))
	}
	got := resultText(res)
	for _, s := range []string{"read-only", "Reconnect AlertKick with write access", "https://example.com is not monitored yet"} {
		if !strings.Contains(got, s) {
			t.Errorf("message lacks %q: %q", s, got)
		}
	}
}

func TestQuickStartReadOnlyGrantStillReturnsExistingMonitor(t *testing.T) {
	api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		monitorsPages(t, w, r, [][]map[string]any{{{"uuid": "e9", "monitor_type": "http", "url": "https://example.com"}}})
	})
	res := callTool(t, api, false, "quick_start_monitor", map[string]any{"url": "example.com"})
	if res.IsError || !strings.Contains(resultText(res), "already monitored") {
		t.Fatalf("read-only lookup should still report the existing monitor: %q", resultText(res))
	}
}

func TestQuickStartAPIForbiddenIsReportedAsReadOnly(t *testing.T) {
	api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			monitorsPages(t, w, r, [][]map[string]any{{}})
			return
		}
		// What middlewares.EnforceMCPWriteScope answers.
		w.WriteHeader(http.StatusForbidden)
		json.NewEncoder(w).Encode(map[string]string{"code": "403", "error": "Forbidden", "message": "This MCP connection was granted read-only access"})
	})
	res := callTool(t, api, true, "quick_start_monitor", map[string]any{"url": "example.com"})
	got := resultText(res)
	if !res.IsError || !strings.Contains(got, "read-only") || !strings.Contains(got, "Reconnect AlertKick with write access") {
		t.Fatalf("expected read-only message, got %q", got)
	}
	if strings.Contains(got, "API returned status") {
		t.Errorf("raw API error leaked: %q", got)
	}
}

func TestQuickStartPlanLimit402ShowsUpgradeURL(t *testing.T) {
	for _, code := range []string{"alert_service_limit_reached", "monitor_limit_reached"} {
		t.Run(code, func(t *testing.T) {
			api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.Method == http.MethodGet {
					monitorsPages(t, w, r, [][]map[string]any{{}})
					return
				}
				w.WriteHeader(http.StatusPaymentRequired)
				json.NewEncoder(w).Encode(map[string]any{
					"error":       code,
					"upgrade_url": "https://acme.alertkick.com/admin/plans",
					"message":     "Limit reached. Your plan allows 3. Please upgrade to add more.",
					"usage":       map[string]any{"current": 3, "limit": 3, "limit_reached": true, "unlimited": false},
				})
			})
			res := callTool(t, api, true, "quick_start_monitor", map[string]any{"url": "example.com"})
			got := resultText(res)
			if !res.IsError {
				t.Fatalf("expected tool error, got %q", got)
			}
			for _, s := range []string{"Not created", "allows 3", "https://acme.alertkick.com/admin/plans"} {
				if !strings.Contains(got, s) {
					t.Errorf("message lacks %q: %q", s, got)
				}
			}
			if strings.Contains(got, "API returned status 402") {
				t.Errorf("raw 402 leaked: %q", got)
			}
		})
	}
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
