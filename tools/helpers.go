package tools

import (
	"alertkick-mcp/client"
	"encoding/json"
	"fmt"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func errorResult(msg string) (*mcp.CallToolResult, any, error) {
	return &mcp.CallToolResult{
		Content: []mcp.Content{
			&mcp.TextContent{Text: msg},
		},
		IsError: true,
	}, nil, nil
}

func textResult(text string) (*mcp.CallToolResult, any, error) {
	return &mcp.CallToolResult{
		Content: []mcp.Content{
			&mcp.TextContent{Text: text},
		},
	}, nil, nil
}

func defaultInt(value, defaultVal int) int {
	if value <= 0 {
		return defaultVal
	}
	return value
}

func defaultString(value, defaultVal string) string {
	if value == "" {
		return defaultVal
	}
	return value
}

func clampLimit(limit, defaultVal, maxVal int) int {
	if limit <= 0 {
		return defaultVal
	}
	if limit > maxVal {
		return maxVal
	}
	return limit
}

// RegisterAll registers every tool group on the server. Both run modes use
// this so the hosted connector and the stdio binary never drift.
func RegisterAll(s *mcp.Server, c *client.Client) {
	RegisterServerTools(s, c)
	RegisterAlertTools(s, c)
	RegisterSecurityEventTools(s, c)
	RegisterMonitorTools(s, c)
	RegisterMonitorTypeTools(s, c)
	RegisterQuickStartTools(s, c)
	RegisterHeartbeatTools(s, c)
	RegisterIncidentTools(s, c)
	RegisterChangeTools(s, c)
	RegisterPrompts(s)
}

// requireWrite returns a tool error result when the connection is
// read-only (OAuth grant without the "write" scope). The api enforces the
// same rule server-side; this just gives the model a clear message.
func requireWrite(c *client.Client) (*mcp.CallToolResult, any, error) {
	if c.CanWrite() {
		return nil, nil, nil
	}
	return errorResult(readOnlyMessage)
}

// annReadOnly builds the annotation block for read-only tools. Directory
// review requires every tool to carry a title plus the applicable
// readOnly/destructive hint; read-only tools may run without per-call
// confirmation in Claude.
func annReadOnly(title string) *mcp.ToolAnnotations {
	f := false
	return &mcp.ToolAnnotations{
		Title:           title,
		ReadOnlyHint:    true,
		DestructiveHint: &f,
		OpenWorldHint:   &f,
	}
}

// annWrite builds the annotation block for state-changing tools.
// destructive=true is only for irreversible changes (deletes, completing a
// change request). Additive
// creates and reversible state changes (pause/resume, acknowledge/resolve,
// enable/disable, change-request steps) are false: ChatGPT's directory
// review rejects destructiveHint on actions the user can undo.
func annWrite(title string, destructive, idempotent bool) *mcp.ToolAnnotations {
	f := false
	d := destructive
	return &mcp.ToolAnnotations{
		Title:           title,
		DestructiveHint: &d,
		IdempotentHint:  idempotent,
		OpenWorldHint:   &f,
	}
}

// annWriteExternal is annWrite for tools whose effect reaches outside the
// workspace: creating or resuming a monitor makes AlertKick's pollers probe
// a host the user names (openWorldHint=true, per ChatGPT's tool scan).
func annWriteExternal(title string, destructive, idempotent bool) *mcp.ToolAnnotations {
	a := annWrite(title, destructive, idempotent)
	t := true
	a.OpenWorldHint = &t
	return a
}

// uiLinkLine builds a "view it in AlertKick" suffix for create-tool
// results: every resource created through an assistant should hand the
// user a doorway into the web UI. Returns "" when no uuid can be found in
// the response (never fails the tool call over a link).
func uiLinkLine(c *client.Client, data []byte, pathPrefix string) string {
	var resp struct {
		UUID string `json:"uuid"`
	}
	if err := json.Unmarshal(data, &resp); err != nil || resp.UUID == "" {
		return ""
	}
	return fmt.Sprintf("\n\nView it in AlertKick: %s%s%s", c.PublicUIBaseURL(), pathPrefix, resp.UUID)
}

// monitorListIsEmpty reports whether a GET /monitors/all page holds no
// monitors at all: a "results" key that is null or an empty array, and no
// positive "total". Anything unparseable counts as not empty, so the nudge
// never appears on a response we do not understand.
func monitorListIsEmpty(data []byte) bool {
	var page struct {
		Results *[]json.RawMessage `json:"results"`
		Total   int64              `json:"total"`
	}
	if err := json.Unmarshal(data, &page); err != nil {
		return false
	}
	if page.Total > 0 {
		return false
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return false
	}
	r, ok := raw["results"]
	if !ok {
		return false
	}
	return string(r) == "null" || (page.Results != nil && len(*page.Results) == 0)
}
