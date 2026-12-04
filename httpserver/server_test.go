package httpserver

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"alertkick-mcp/config"
)

func testServer() *Server {
	return New(&config.Config{
		HTTPAddr:        ":0",
		PublicURL:       testIssuer,
		OAuthSigningKey: testKey,
		InternalAPIURL:  "http://api.invalid:9191",
		TenantDomain:    "alertkick.test",
		DocsURL:         "https://docs.alertkick.test",
	}, "test")
}

func TestUnauthenticatedMCPGets401WithChallenge(t *testing.T) {
	s := testServer()
	h := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("handler reached without auth")
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/mcp", nil))

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	www := rec.Header().Get("WWW-Authenticate")
	if !strings.Contains(www, `resource_metadata="`+testIssuer+`/.well-known/oauth-protected-resource"`) {
		t.Fatalf("WWW-Authenticate missing resource_metadata: %q", www)
	}
	if !strings.HasPrefix(www, "Bearer ") {
		t.Fatalf("WWW-Authenticate must be a Bearer challenge: %q", www)
	}
}

func TestAuthenticatedRequestReachesHandler(t *testing.T) {
	s := testServer()
	reached := false
	h := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		claims, _ := r.Context().Value(claimsKey).(*AccessClaims)
		if claims == nil || claims.Subdomain != "acme" {
			t.Fatalf("claims not propagated: %+v", claims)
		}
	}))
	req := httptest.NewRequest("POST", "/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+mintTestToken(t, testKey, validClaims()))
	h.ServeHTTP(httptest.NewRecorder(), req)
	if !reached {
		t.Fatal("valid token did not reach handler")
	}
}

func TestProtectedResourceMetadata(t *testing.T) {
	s := testServer()
	rec := httptest.NewRecorder()
	s.protectedResourceMetadata(rec, httptest.NewRequest("GET", "/.well-known/oauth-protected-resource", nil))
	body := rec.Body.String()
	for _, want := range []string{`"resource":"` + testResource + `"`, `"authorization_servers":["` + testIssuer + `"]`, `"read"`, `"write"`} {
		if !strings.Contains(body, want) {
			t.Errorf("metadata missing %s in %s", want, body)
		}
	}
}

func TestAccessLogPassesStatusThrough(t *testing.T) {
	h := withAccessLog(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTeapot)
		w.Write([]byte("x"))
	}))
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	req.Header.Set("X-Forwarded-For", "203.0.113.9, 10.0.0.1")
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusTeapot {
		t.Fatalf("status = %d, want 418", rr.Code)
	}
	if got := clientIP(req); got != "203.0.113.9" {
		t.Fatalf("clientIP = %q, want first XFF hop", got)
	}
}

// The access log wraps the mux while requireAuth runs inside it, so the
// tenant only reaches the log line through the shared claimsHolder. Prod
// logged every request without a tenant until this was wired up.
func TestAccessLogCarriesTenantFromRequireAuth(t *testing.T) {
	var buf bytes.Buffer
	orig := jsonLog
	jsonLog = json.NewEncoder(&buf)
	defer func() { jsonLog = orig }()

	s := testServer()
	h := withAccessLog(s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})))
	req := httptest.NewRequest("POST", "/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+mintTestToken(t, testKey, validClaims()))
	h.ServeHTTP(httptest.NewRecorder(), req)

	var entry map[string]any
	if err := json.Unmarshal(buf.Bytes(), &entry); err != nil {
		t.Fatalf("access log line not JSON: %v (%q)", err, buf.String())
	}
	if entry["tenant"] != "acme" {
		t.Fatalf("tenant = %v, want acme (%s)", entry["tenant"], buf.String())
	}

	buf.Reset()
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/mcp", nil))
	entry = nil
	if err := json.Unmarshal(buf.Bytes(), &entry); err != nil {
		t.Fatalf("access log line not JSON: %v (%q)", err, buf.String())
	}
	if _, ok := entry["tenant"]; ok {
		t.Fatalf("unauthenticated request logged a tenant: %s", buf.String())
	}
}

// Claude's connector advertises a current MCP-Protocol-Version header. The
// SDK 400s any version it does not list, which showed up in prod as a
// "Bad Request: Unsupported protocol version" on the FIRST POST of every
// session before the client renegotiated down and succeeded. Pinning the
// SDK too far behind the spec reintroduces that wasted round trip, so
// assert every currently-published protocol version is accepted.
func TestSupportedProtocolVersionsAreAccepted(t *testing.T) {
	s := testServer()
	h := s.requireAuth(s.streamableHandler())
	token := mintTestToken(t, testKey, validClaims())

	// Same list the Server Card advertises, so the two cannot drift.
	for _, version := range supportedProtocolVersions {
		body := strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
		req := httptest.NewRequest("POST", "/mcp", body)
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("MCP-Protocol-Version", version)

		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code == http.StatusBadRequest && strings.Contains(rec.Body.String(), "Unsupported protocol version") {
			t.Errorf("protocol version %s rejected: %s", version, strings.TrimSpace(rec.Body.String()))
		}
	}
}

// The Server Card is fetched before any connection, so its claims must not
// contradict what a client sees afterwards.
func TestServerCard(t *testing.T) {
	s := testServer()
	req := httptest.NewRequest("GET", "/mcp/server-card", nil)
	req.Header.Set("Accept", "application/mcp-server-card+json")
	rec := httptest.NewRecorder()
	http.HandlerFunc(s.serverCard).ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/mcp-server-card+json" {
		t.Errorf("Content-Type = %q, want application/mcp-server-card+json", ct)
	}

	var card map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &card); err != nil {
		t.Fatalf("card is not valid JSON: %v", err)
	}
	for _, k := range []string{"$schema", "name", "description", "version"} {
		if card[k] == nil || card[k] == "" {
			t.Errorf("required field %q missing or empty", k)
		}
	}
	// Reverse-DNS with exactly one slash, per the schema pattern.
	name, _ := card["name"].(string)
	if strings.Count(name, "/") != 1 {
		t.Errorf("name = %q, must contain exactly one slash", name)
	}
	// A leading "v" is not semver and the schema asks for semver.
	if v, _ := card["version"].(string); strings.HasPrefix(v, "v") {
		t.Errorf("version = %q, should not carry a leading v", v)
	}

	remotes, _ := card["remotes"].([]interface{})
	if len(remotes) != 1 {
		t.Fatalf("want exactly one remote, got %d", len(remotes))
	}
	r0, _ := remotes[0].(map[string]interface{})
	if r0["type"] != "streamable-http" {
		t.Errorf("remote type = %v, want streamable-http", r0["type"])
	}
	got, _ := r0["supportedProtocolVersions"].([]interface{})
	if len(got) != len(supportedProtocolVersions) {
		t.Errorf("card advertises %d protocol versions, server accepts %d",
			len(got), len(supportedProtocolVersions))
	}
}

// Production v0.3.0 answered initialize with no instructions at all, and 19
// of 19 connector signups stopped after initialize and tools/list. Pin that
// the hosted endpoint sends the first-run instructions and advertises
// prompts, over the real streamable-HTTP transport.
func TestInitializeOverHTTPCarriesFirstRunInstructionsAndPrompts(t *testing.T) {
	s := testServer()
	h := s.requireAuth(s.streamableHandler())
	body := strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"probe","version":"0"}}}`)
	req := httptest.NewRequest("POST", "/mcp", body)
	req.Header.Set("Authorization", "Bearer "+mintTestToken(t, testKey, validClaims()))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("initialize status = %d: %s", rec.Code, rec.Body.String())
	}
	raw := rec.Body.String()
	// The response is JSON or a single SSE "data:" event.
	if i := strings.Index(raw, "data:"); i >= 0 {
		raw = strings.TrimSpace(raw[i+len("data:"):])
		if j := strings.Index(raw, "\n"); j >= 0 {
			raw = raw[:j]
		}
	}
	var resp struct {
		Result struct {
			Instructions string                     `json:"instructions"`
			Capabilities map[string]json.RawMessage `json:"capabilities"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(raw), &resp); err != nil {
		t.Fatalf("decode %q: %v", raw, err)
	}
	if !strings.Contains(resp.Result.Instructions, "quick_start_monitor") || !strings.Contains(resp.Result.Instructions, "FIRST RUN") {
		t.Errorf("initialize instructions missing first-run guidance: %q", resp.Result.Instructions)
	}
	for _, c := range []string{"tools", "prompts"} {
		if _, ok := resp.Result.Capabilities[c]; !ok {
			t.Errorf("capability %q not advertised: %v", c, resp.Result.Capabilities)
		}
	}
}

// The access log reads the JSON-RPC method off POST /mcp so a session's
// steps (initialize, tools/list, prompts/get, tools/call) show in the logs,
// and the handler must still get the whole body.
func TestAccessLogRecordsRPCMethodAndKeepsBody(t *testing.T) {
	var buf bytes.Buffer
	orig := jsonLog
	jsonLog = json.NewEncoder(&buf)
	defer func() { jsonLog = orig }()

	var seen string
	h := withAccessLog(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		seen = string(b)
	}))
	cases := []struct {
		body string
		want map[string]any
		gone []string
	}{
		{`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"claude-ai","version":"0.1.0"}}}`,
			map[string]any{"rpc_method": "initialize", "client_name": "claude-ai", "client_version": "0.1.0", "protocol_version": "2025-06-18"}, nil},
		{`{"jsonrpc":"2.0","method":"notifications/initialized"}`, map[string]any{"rpc_method": "notifications/initialized"}, []string{"client_name"}},
		{`{"jsonrpc":"2.0","id":2,"method":"prompts/get","params":{"name":"monitor_my_website","arguments":{"url":"https://secret.example"}}}`,
			map[string]any{"rpc_method": "prompts/get", "rpc_name": "monitor_my_website"}, []string{"arguments", "url"}},
		{`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"quick_start_monitor","arguments":{"url":"https://secret.example"}}}`,
			map[string]any{"rpc_method": "tools/call", "rpc_name": "quick_start_monitor"}, nil},
		{`[{"jsonrpc":"2.0","id":4,"method":"tools/list"},{"jsonrpc":"2.0","id":9,"result":{}}]`, map[string]any{"rpc_method": "tools/list,response"}, nil},
		{`not json`, nil, []string{"rpc_method"}},
	}
	for _, c := range cases {
		buf.Reset()
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/mcp", strings.NewReader(c.body)))
		if seen != c.body {
			t.Fatalf("handler body = %q, want %q", seen, c.body)
		}
		if strings.Contains(buf.String(), "secret.example") {
			t.Fatalf("log line leaked arguments: %s", buf.String())
		}
		var entry map[string]any
		if err := json.Unmarshal(buf.Bytes(), &entry); err != nil {
			t.Fatalf("access log line not JSON: %v (%q)", err, buf.String())
		}
		for k, v := range c.want {
			if entry[k] != v {
				t.Errorf("%s: %s = %v, want %v", c.body, k, entry[k], v)
			}
		}
		for _, k := range c.gone {
			if _, ok := entry[k]; ok {
				t.Errorf("%s: unexpected field %s", c.body, k)
			}
		}
	}

	// A body over the peek cap reaches the handler whole and logs no rpc fields.
	big := `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"x","arguments":{"pad":"` + strings.Repeat("a", maxRPCPeek) + `"}}}`
	buf.Reset()
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/mcp", strings.NewReader(big)))
	if seen != big {
		t.Fatalf("large body truncated: got %d bytes, want %d", len(seen), len(big))
	}
	if strings.Contains(buf.String(), "rpc_method") {
		t.Fatalf("oversized body should log no rpc fields: %s", buf.String())
	}
}
