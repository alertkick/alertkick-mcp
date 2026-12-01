package tools

// MCP prompts: ready-made first steps that clients show to the user
// (Claude lists them under the connector's "+" menu; Claude Code exposes
// them as slash commands). A person who has just connected AlertKick and
// does not know what to type gets one click instead of a blank box. They
// are plain text and never call the api themselves, so they work on a
// read-only connection too (the tools they lead to explain read-only).
//
// The consent page in alertkick-ui (OAuthConsent.js, ConnectorFirstPrompts)
// shows the same first prompts as copy-paste text; keep the wording in sync.

import (
	"context"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func promptText(description, text string) *mcp.GetPromptResult {
	return &mcp.GetPromptResult{
		Description: description,
		Messages: []*mcp.PromptMessage{{
			Role:    "user",
			Content: &mcp.TextContent{Text: text},
		}},
	}
}

// RegisterPrompts registers the first-run prompts.
func RegisterPrompts(s *mcp.Server) {
	s.AddPrompt(&mcp.Prompt{
		Name:        "monitor_my_website",
		Title:       "Monitor my website",
		Description: "Start here: watch your website, its SSL certificate and its domain expiry, and get alert emails when something breaks.",
		Arguments: []*mcp.PromptArgument{{
			Name:        "url",
			Title:       "Website address",
			Description: "Your website, e.g. example.com or https://example.com",
			Required:    true,
		}},
	}, func(ctx context.Context, req *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
		url := strings.TrimSpace(req.Params.Arguments["url"])
		if url == "" {
			return nil, fmt.Errorf("url is required: the website to monitor, e.g. example.com")
		}
		return promptText("Set up uptime, SSL and domain-expiry monitoring for a website",
			"Start monitoring my website "+url+" in AlertKick with quick_start_monitor. Then tell me in plain words: the response time, how many days are left on the SSL certificate, when the domain expires, and which email address gets the alerts."), nil
	})

	s.AddPrompt(&mcp.Prompt{
		Name:        "whats_happening",
		Title:       "What needs my attention?",
		Description: "Summarise what AlertKick is watching and anything that needs attention right now.",
	}, func(ctx context.Context, req *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
		return promptText("Status summary of the workspace",
			"What needs my attention in AlertKick right now? Check my monitors, open alerts and open incidents, tell me what is down or at risk, and what to do first. If nothing is being monitored yet, offer to start with my website."), nil
	})

	s.AddPrompt(&mcp.Prompt{
		Name:        "monitor_my_cron_job",
		Title:       "Get alerted when a cron job stops running",
		Description: "Create a heartbeat for a scheduled job and get the one-line ping to add to it.",
		Arguments: []*mcp.PromptArgument{{
			Name:        "job",
			Title:       "Job name",
			Description: "What the job does, e.g. nightly database backup",
			Required:    true,
		}},
	}, func(ctx context.Context, req *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
		job := strings.TrimSpace(req.Params.Arguments["job"])
		if job == "" {
			return nil, fmt.Errorf("job is required: what the cron job does, e.g. nightly database backup")
		}
		return promptText("Heartbeat monitor for a cron job",
			"Alert me in AlertKick if my cron job \""+job+"\" stops running. Create a heartbeat for it with create_heartbeat (ask me how often it runs if I haven't said) and show me the exact ping command to add to the end of the job."), nil
	})
}
