package httpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"alertkick-mcp/client"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type bearerRT struct{ tok string }

func (b bearerRT) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.tok)
	return http.DefaultTransport.RoundTrip(r)
}

// connectHosted runs the real hosted handler (auth + stateless streamable
// HTTP) and connects the go-sdk client to it, the way Claude does.
func connectHosted(t *testing.T) (*mcp.ClientSession, context.Context) {
	t.Helper()
	s := testServer()
	ts := httptest.NewServer(s.requireAuth(s.streamableHandler()))
	t.Cleanup(ts.Close)
	tok := mintTestToken(t, testKey, validClaims())
	ctx := context.Background()
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "probe", Version: "0"}, nil).Connect(ctx,
		&mcp.StreamableClientTransport{Endpoint: ts.URL, HTTPClient: &http.Client{Transport: bearerRT{tok}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cs.Close() })
	return cs, ctx
}

func resetReported() {
	reportedMu.Lock()
	reported = map[string]time.Time{}
	reportedMu.Unlock()
}

func TestFirstDiscoverAndFirstToolCallAreReportedOncePerTenant(t *testing.T) {
	resetReported()
	var mu sync.Mutex
	got := map[string]int{}
	orig := reportActivity
	reportActivity = func(c *client.Client, event string) error {
		mu.Lock()
		got[event]++
		mu.Unlock()
		return nil
	}
	defer func() { reportActivity = orig }()

	cs, ctx := connectHosted(t)
	for i := 0; i < 2; i++ {
		if _, err := cs.ListTools(ctx, nil); err != nil {
			t.Fatal(err)
		}
		// The api is unreachable in tests, so the tool reports an error
		// result; the model still called a tool, which is what counts.
		if _, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "list_poller_locations", Arguments: map[string]any{}}); err != nil {
			t.Fatal(err)
		}
	}
	// A second connection (Claude reconnects) must not report again.
	connectHosted(t)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		ok := got[activityDiscover] >= 1 && got[activityToolCall] >= 1
		mu.Unlock()
		if ok {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if got[activityDiscover] != 1 || got[activityToolCall] != 1 {
		t.Fatalf("reports = %v, want one discover and one tool_call", got)
	}
}

func TestFailedActivityReportIsRetriedOnlyAfterTheBackoff(t *testing.T) {
	resetReported()
	calls := make(chan struct{}, 10)
	orig := reportActivity
	reportActivity = func(c *client.Client, event string) error {
		calls <- struct{}{}
		return &client.APIError{Status: 404}
	}
	defer func() { reportActivity = orig }()

	reportOnce("acme", activityDiscover, &client.Client{})
	<-calls
	time.Sleep(20 * time.Millisecond)
	reportOnce("acme", activityDiscover, &client.Client{})
	select {
	case <-calls:
		t.Fatal("retried before the backoff")
	case <-time.After(50 * time.Millisecond):
	}
	reportedMu.Lock()
	until := reported["acme|"+activityDiscover]
	reportedMu.Unlock()
	if d := time.Until(until); d < activityRetryAfter-time.Minute || d > activityRetryAfter {
		t.Fatalf("retry-after = %v", d)
	}
}

func TestPromptsGetIsLoggedWithThePromptName(t *testing.T) {
	resetReported()
	orig := reportActivity
	reportActivity = func(*client.Client, string) error { return nil }
	defer func() { reportActivity = orig }()
	var buf bytes.Buffer
	origLog := jsonLog
	jsonLog = json.NewEncoder(&buf)
	defer func() { jsonLog = origLog }()

	cs, ctx := connectHosted(t)
	if _, err := cs.GetPrompt(ctx, &mcp.GetPromptParams{Name: "start_here"}); err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) != nil {
			continue
		}
		if m["msg"] == "prompt_get" {
			found = true
			if m["prompt"] != "start_here" || m["outcome"] != "ok" || m["tenant"] == "" {
				t.Errorf("prompt_get entry = %v", m)
			}
		}
	}
	if !found {
		t.Fatalf("no prompt_get log line in %s", buf.String())
	}
}
