package tools

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"alertkick-mcp/client"
	"alertkick-mcp/config"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func firstRunSession(t *testing.T) (*mcp.ClientSession, context.Context) {
	t.Helper()
	cfg := &config.Config{InternalAPIURL: "http://unused", TenantDomain: "alertkick.test"}
	c := client.NewTenantClient(cfg, "test", "acme", "tok", false)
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
	t.Cleanup(func() { cs.Close() })
	return cs, ctx
}

func TestInstructionsTellClaudeToOfferFirstStepProactively(t *testing.T) {
	cs, _ := firstRunSession(t)
	got := cs.InitializeResult().Instructions
	for _, want := range []string{
		"FIRST RUN",
		"call list_monitors once",
		"no monitors",
		"do not wait to be asked",
		"What's your website's address?",
		"call quick_start_monitor with it straight away",
		"Do not first ask about intervals",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("instructions lack %q", want)
		}
	}
	if i, j := strings.Index(got, "FIRST RUN"), strings.Index(got, "Tools:"); i < 0 || j < 0 || i > j {
		t.Errorf("the first-run paragraph must come before the tool list")
	}
}

func TestFirstRunPromptsAreListedAndRendered(t *testing.T) {
	cs, ctx := firstRunSession(t)
	lp, err := cs.ListPrompts(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]*mcp.Prompt{}
	for _, p := range lp.Prompts {
		have[p.Name] = p
		if p.Title == "" || p.Description == "" {
			t.Errorf("prompt %s needs a title and description", p.Name)
		}
	}
	for _, name := range []string{"monitor_my_website", "whats_happening", "monitor_my_cron_job"} {
		if have[name] == nil {
			t.Fatalf("prompt %s not listed; have %v", name, have)
		}
	}
	if a := have["monitor_my_website"].Arguments; len(a) != 1 || a[0].Name != "url" || !a[0].Required {
		t.Errorf("monitor_my_website arguments = %+v", a)
	}

	res, err := cs.GetPrompt(ctx, &mcp.GetPromptParams{Name: "monitor_my_website", Arguments: map[string]string{"url": " example.com "}})
	if err != nil {
		t.Fatal(err)
	}
	txt := res.Messages[0].Content.(*mcp.TextContent).Text
	for _, want := range []string{"example.com", "quick_start_monitor", "SSL certificate", "email address gets the alerts"} {
		if !strings.Contains(txt, want) {
			t.Errorf("prompt text lacks %q: %s", want, txt)
		}
	}
	if res.Messages[0].Role != "user" {
		t.Errorf("role = %q", res.Messages[0].Role)
	}
	if _, err := cs.GetPrompt(ctx, &mcp.GetPromptParams{Name: "monitor_my_website"}); err == nil {
		t.Error("missing url should be an error")
	}
	res, err = cs.GetPrompt(ctx, &mcp.GetPromptParams{Name: "monitor_my_cron_job", Arguments: map[string]string{"job": "nightly backup"}})
	if err != nil || !strings.Contains(res.Messages[0].Content.(*mcp.TextContent).Text, "create_heartbeat") {
		t.Errorf("cron prompt: %v %+v", err, res)
	}
	if res, err = cs.GetPrompt(ctx, &mcp.GetPromptParams{Name: "whats_happening"}); err != nil || len(res.Messages) != 1 {
		t.Errorf("whats_happening: %v %+v", err, res)
	}
}

func TestListMonitorsOnEmptyWorkspaceNudgesTowardQuickStart(t *testing.T) {
	for name, body := range map[string]string{
		"empty array": `{"results":[],"total":0,"page":1}`,
		"null":        `{"results":null,"total":0}`,
	} {
		t.Run(name, func(t *testing.T) {
			api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.Write([]byte(body))
			})
			res := callTool(t, api, false, "list_monitors", map[string]any{})
			got := resultText(res)
			if res.IsError || !strings.Contains(got, "no monitors yet") || !strings.Contains(got, "quick_start_monitor") {
				t.Fatalf("expected nudge, got %q", got)
			}
		})
	}
}

func TestListMonitorsDoesNotNudgeWhenThereAreMonitorsOrPagedPastTheEnd(t *testing.T) {
	cases := []struct {
		name   string
		body   string
		args   map[string]any
		nudged bool
	}{
		{"has monitors", `{"results":[{"uuid":"m1","monitor_type":"http"}],"total":1}`, map[string]any{}, false},
		{"empty page but total > 0", `{"results":[],"total":7}`, map[string]any{}, false},
		{"offset past the end", `{"results":[],"total":0}`, map[string]any{"offset": 50}, false},
		{"no results key", `{"error":"x"}`, map[string]any{}, false},
		{"not json", `ok`, map[string]any{}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.Write([]byte(tc.body))
			})
			got := resultText(callTool(t, api, false, "list_monitors", tc.args))
			if strings.Contains(got, "no monitors yet") != tc.nudged {
				t.Errorf("nudged = %v, want %v: %q", !tc.nudged, tc.nudged, got)
			}
		})
	}
}

func TestMonitorListIsEmpty(t *testing.T) {
	for body, want := range map[string]bool{
		`{"results":[]}`: true, `{"results":null}`: true, `{"results":[{"a":1}]}`: false,
		`{"results":[],"total":3}`: false, `[]`: false, ``: false,
	} {
		if got := monitorListIsEmpty([]byte(body)); got != want {
			t.Errorf("monitorListIsEmpty(%s) = %v, want %v", body, got, want)
		}
	}
}

func TestInstructionsOpenWithTheOneLineFirstStep(t *testing.T) {
	cs, _ := firstRunSession(t)
	got := cs.InitializeResult().Instructions
	first := strings.SplitN(got, "\n", 2)[0]
	if first != "FIRST STEP: ask the user for their website's URL, then call quick_start_monitor with it." {
		t.Errorf("instructions must open with the one-line first step, got %q", first)
	}
}

func TestStartHerePromptIsListedFirstAndNeedsNoArguments(t *testing.T) {
	cs, ctx := firstRunSession(t)
	lp, err := cs.ListPrompts(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(lp.Prompts) != 4 {
		t.Fatalf("want 4 prompts, got %d", len(lp.Prompts))
	}
	p := lp.Prompts[0]
	if p.Name != StartHerePrompt {
		var names []string
		for _, q := range lp.Prompts {
			names = append(names, q.Name)
		}
		t.Fatalf("start_here must be first, order = %v", names)
	}
	if len(p.Arguments) != 0 {
		t.Errorf("start_here must be one click, has arguments %+v", p.Arguments)
	}
	if !strings.HasPrefix(p.Description, "Start here.") || !strings.HasPrefix(p.Title, "Start here") {
		t.Errorf("start_here title/description = %q / %q", p.Title, p.Description)
	}
	for _, q := range lp.Prompts[1:] {
		if strings.Contains(strings.ToLower(q.Description), "start here") {
			t.Errorf("only start_here may say start here; %s does", q.Name)
		}
	}
	res, err := cs.GetPrompt(ctx, &mcp.GetPromptParams{Name: StartHerePrompt})
	if err != nil {
		t.Fatal(err)
	}
	txt := res.Messages[0].Content.(*mcp.TextContent).Text
	for _, want := range []string{"Ask me for my website's address", "quick_start_monitor", "SSL certificate", "email address gets the alerts"} {
		if !strings.Contains(txt, want) {
			t.Errorf("start_here text lacks %q: %s", want, txt)
		}
	}
}
