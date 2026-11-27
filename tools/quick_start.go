package tools

// quick_start_monitor is the first-run path for a newly connected
// assistant: one argument (the user's website), one call, a working
// monitor and a link into AlertKick. It is idempotent by URL so a model
// that calls it twice, or a user who already set the site up in the web
// app, never ends up with duplicates.

import (
	"alertkick-mcp/client"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type quickStartMonitorInput struct {
	URL         string `json:"url" jsonschema:"the website to monitor, e.g. example.com or https://example.com/health; https:// is assumed when no scheme is given (required)"`
	DisplayName string `json:"display_name,omitempty" jsonschema:"name for the monitor (optional; defaults to the host and path, e.g. example.com)"`
}

const (
	quickStartIntervalSeconds = 300
	quickStartFailures        = 3
	quickStartSSLAlertDays    = 14
	// The duplicate lookup reads at most quickStartMaxPages pages of
	// quickStartPageSize monitors.
	quickStartPageSize = 200
	quickStartMaxPages = 25
)

// RegisterQuickStartTools registers quick_start_monitor.
func RegisterQuickStartTools(s *mcp.Server, c *client.Client) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        "quick_start_monitor",
		Annotations: annWrite("Quick start: monitor a website", false, true),
		Description: "The fastest way to start with AlertKick: give the user's website URL and it creates an uptime monitor checking it every 5 minutes (alerting after 3 consecutive failures), plus TLS certificate expiry alerts 14 days ahead for https sites. If the site is already monitored it returns the existing monitor instead of creating a duplicate. Returns the monitor id and a link to view it in AlertKick. Alerts go to the workspace's default escalation policy. Use create_https_monitor instead when the user wants custom intervals, status codes or body checks.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in quickStartMonitorInput) (*mcp.CallToolResult, any, error) {
		target, err := normaliseSiteURL(in.URL)
		if err != nil {
			return errorResult(err.Error())
		}

		// Look for an existing monitor first. This is a read, so it also
		// runs on a read-only connection: a user whose site is already
		// watched gets a useful answer either way.
		existing, err := findMonitorForURL(c, target)
		if err != nil {
			if msg, ok := accessDeniedMessage(err); ok {
				return errorResult(msg)
			}
			return errorResult("Could not check for an existing monitor, so nothing was created (to avoid a duplicate): " + err.Error())
		}
		if existing != nil {
			return textResult(existingMonitorText(c, target, existing))
		}

		if !c.CanWrite() {
			return errorResult(fmt.Sprintf("%s is not monitored yet, but this AlertKick connection is read-only, so quick_start_monitor can't create the monitor. Reconnect AlertKick with write access (remove the connector and add it again, approving write access) and try again. Read tools such as list_monitors and list_alerts still work.", target))
		}

		name := strings.TrimSpace(in.DisplayName)
		if name == "" {
			name = defaultMonitorName(target)
		}
		https := strings.HasPrefix(target, "https://")
		payload := map[string]interface{}{
			"display_name":           name,
			"monitor_type":           "http",
			"url":                    target,
			"http_method":            "GET",
			"expected_status_code":   200,
			"timeout_seconds":        30,
			"check_interval_seconds": quickStartIntervalSeconds,
			"failure_threshold":      quickStartFailures,
			"ssl_cert_monitoring":    https,
		}
		if https {
			payload["ssl_cert_expiry_alert_days"] = quickStartSSLAlertDays
		}
		data, err := c.CreateMonitor(payload)
		if err != nil {
			return writeFailure(c, "Failed to create monitor", err)
		}
		var created struct {
			UUID        string `json:"uuid"`
			DisplayName string `json:"display_name"`
		}
		if jerr := json.Unmarshal(data, &created); jerr != nil || created.UUID == "" {
			return textResult("Monitor created for " + target + ": " + string(data))
		}
		if created.DisplayName != "" {
			name = created.DisplayName
		}
		var b strings.Builder
		fmt.Fprintf(&b, "Created an uptime monitor for %s.\n", target)
		fmt.Fprintf(&b, "- Monitor: %s (id %s)\n", name, created.UUID)
		fmt.Fprintf(&b, "- Checks: GET every %d minutes, expects HTTP 200, alerts after %d consecutive failures\n", quickStartIntervalSeconds/60, quickStartFailures)
		if https {
			fmt.Fprintf(&b, "- TLS certificate: alerts %d days before it expires\n", quickStartSSLAlertDays)
		} else {
			b.WriteString("- TLS certificate: not checked (http URL); use https:// to add certificate expiry alerts\n")
		}
		b.WriteString("- Alerts go to the workspace's default escalation policy\n")
		fmt.Fprintf(&b, "\nView it in AlertKick: %s/monitors/%s", c.PublicUIBaseURL(), created.UUID)
		b.WriteString("\n\nThe first check runs within a few minutes; get_monitor shows its status. Good next steps: create_domain_expiry_monitor for the domain, create_heartbeat for cron jobs, add_server for a Linux server.")
		return textResult(b.String())
	})
}

// normaliseSiteURL turns what a person types ("Example.com", "example.com/",
// "http://example.com:80/health#top") into the URL the monitor checks:
// https:// assumed, scheme and host lower-cased, default port, trailing dot,
// bare "/" path and fragment dropped. It rejects anything AlertKick's
// internet-facing pollers cannot reach (localhost, private addresses,
// single-label hosts) and non-web schemes.
func normaliseSiteURL(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("url is required: the website to monitor, e.g. https://example.com")
	}
	if strings.ContainsAny(s, " \t\r\n") {
		return "", fmt.Errorf("%q is not a valid website address: it contains spaces", s)
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", fmt.Errorf("%q is not a valid website address, e.g. https://example.com", strings.TrimSpace(raw))
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("url must be an http or https website address (got %s://)", scheme)
	}
	if u.User != nil {
		return "", errors.New("url must not contain a username or password")
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" {
		return "", fmt.Errorf("%q has no host name, e.g. https://example.com", strings.TrimSpace(raw))
	}
	if !publicHost(host) {
		return "", fmt.Errorf("%s is not reachable from the internet. AlertKick checks websites from its own poller locations, so use a public host name such as example.com", host)
	}
	port := u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	hostport := host
	switch {
	case port != "":
		hostport = net.JoinHostPort(host, port)
	case strings.Contains(host, ":"):
		hostport = "[" + host + "]"
	}
	path := u.EscapedPath()
	if path == "/" {
		path = ""
	}
	out := scheme + "://" + hostport + path
	if u.RawQuery != "" {
		out += "?" + u.RawQuery
	}
	return out, nil
}

func publicHost(host string) bool {
	if ip := net.ParseIP(host); ip != nil {
		return !(ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast())
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
		return false
	}
	return strings.Contains(host, ".")
}

// urlMatchKey is the comparison form for duplicate detection: the
// normalised URL without its scheme, so http://example.com and
// https://example.com/ count as the same site.
func urlMatchKey(raw string) string {
	n, err := normaliseSiteURL(raw)
	if err != nil {
		return ""
	}
	if i := strings.Index(n, "://"); i >= 0 {
		n = n[i+3:]
	}
	return n
}

// findMonitorForURL pages through the workspace's monitors looking for an
// http/api monitor on the same URL. The api has no URL filter on
// /monitors/all, so this is client-side.
func findMonitorForURL(c *client.Client, target string) (*client.MonitorSummary, error) {
	want := urlMatchKey(target)
	for page := 1; page <= quickStartMaxPages; page++ {
		res, err := c.ListMonitorsPage(page, quickStartPageSize)
		if err != nil {
			return nil, err
		}
		for i := range res.Results {
			m := res.Results[i]
			if m.MonitorType != "http" && m.MonitorType != "api" {
				continue
			}
			if urlMatchKey(m.URL) == want {
				return &m, nil
			}
		}
		if !res.HasNext || len(res.Results) == 0 {
			return nil, nil
		}
	}
	return nil, nil
}

func existingMonitorText(c *client.Client, target string, m *client.MonitorSummary) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s is already monitored in AlertKick, so nothing new was created.\n", target)
	fmt.Fprintf(&b, "- Monitor: %s (id %s)\n", defaultString(m.DisplayName, m.URL), m.UUID)
	fmt.Fprintf(&b, "- URL: %s (%s monitor)\n", m.URL, m.MonitorType)
	if m.Status != "" {
		fmt.Fprintf(&b, "- Status: %s\n", m.Status)
	}
	if m.SSLCertMonitoring {
		b.WriteString("- TLS certificate expiry alerts: on\n")
	}
	fmt.Fprintf(&b, "\nView it in AlertKick: %s/monitors/%s", c.PublicUIBaseURL(), m.UUID)
	b.WriteString("\n\nUse get_monitor for its full configuration and recent checks.")
	return b.String()
}

// defaultMonitorName is host plus path, e.g. "example.com/health".
func defaultMonitorName(target string) string {
	n := target
	if i := strings.Index(n, "://"); i >= 0 {
		n = n[i+3:]
	}
	if i := strings.IndexByte(n, '?'); i >= 0 {
		n = n[:i]
	}
	return n
}
