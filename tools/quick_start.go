package tools

// quick_start_monitor is the first-run path for a newly connected
// assistant: one argument (the user's website), one call, and the site is
// covered three ways: an uptime monitor, its TLS certificate (a setting on
// the uptime monitor; the api has no separate certificate type), and a
// domain-registration expiry monitor for the registrable domain. It is
// idempotent per URL and per domain, so a second call, or a site already
// set up in the web app, never produces duplicates.
//
// Alert routing needs no wiring here: monitors created without an
// escalation_policy_uuid get the account's default policy
// (alertkick-api api/v1/monitor/monitor_create.go), and signup creates that
// policy to email the owner on trigger and resolve
// (api/v1/auth/auth_register.go CreateDefaultClientEscalationPolicy). The
// tool reads the policy back and tells the user who will be emailed.

import (
	"alertkick-mcp/client"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/net/publicsuffix"
)

type quickStartMonitorInput struct {
	URL         string `json:"url" jsonschema:"the user's website, e.g. example.com or https://example.com; https:// is assumed when no scheme is given (required)"`
	DisplayName string `json:"display_name,omitempty" jsonschema:"name for the uptime monitor (optional; defaults to the host and path, e.g. example.com)"`
}

const (
	quickStartIntervalSeconds = 300
	quickStartFailures        = 3
	quickStartSSLAlertDays    = 14
	quickStartDomainAlertDays = 30
	quickStartDomainInterval  = 86400 // RDAP data changes daily at most
	// The duplicate lookup reads at most quickStartMaxPages pages of
	// quickStartPageSize monitors.
	quickStartPageSize = 200
	quickStartMaxPages = 25
)

// The api dispatches a just-created monitor on the poller dispatcher's
// next tick (15s by default, newMonitorImmediateWindow in
// poller_dispatcher/dispatcher.go), so a short bounded wait usually
// catches the first result. Variables so tests can shrink them.
var (
	quickStartWaitBudget = 20 * time.Second
	quickStartPollEvery  = 2 * time.Second
)

// quickStartItem is one of the monitors the tool ensures exists.
type quickStartItem struct {
	uuid    string
	name    string
	target  string
	created bool
	err     string // set when this item could not be created
}

// RegisterQuickStartTools registers quick_start_monitor.
func RegisterQuickStartTools(s *mcp.Server, c *client.Client) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        "quick_start_monitor",
		Annotations: annWriteExternal("Quick start: monitor a website, its SSL certificate and domain", false, true),
		Description: "START HERE for a new AlertKick user, and the first tool to call when the workspace has no monitors yet: ask the user for their website URL and pass it here. One call sets up three things: an uptime monitor for the site (checked every 5 minutes, alerting after 3 consecutive failures), TLS/SSL certificate expiry alerts 14 days ahead (https sites), and a domain-registration expiry monitor for the registrable domain (alerting 30 days ahead). Anything that already exists is returned instead of duplicated, so it is safe to call again. Waits briefly for the first check and returns the response time, SSL days left and domain expiry date when available, who alert emails go to, and links to view everything in AlertKick. Use create_https_monitor or create_domain_expiry_monitor instead only when the user wants custom settings.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in quickStartMonitorInput) (*mcp.CallToolResult, any, error) {
		target, err := normaliseSiteURL(in.URL)
		if err != nil {
			return errorResult(err.Error())
		}
		domain := registrableDomainOf(target)

		// Look for existing monitors first. This is a read, so it also runs
		// on a read-only connection: a user whose site is already watched
		// gets a useful answer either way.
		siteMon, domainMon, err := findQuickStartMonitors(c, target, domain)
		if err != nil {
			if msg, ok := accessDeniedMessage(err); ok {
				return errorResult(msg)
			}
			return errorResult("Could not check for existing monitors, so nothing was created (to avoid duplicates): " + err.Error())
		}

		site := quickStartItem{target: target}
		if siteMon != nil {
			site.uuid, site.name = siteMon.UUID, defaultString(siteMon.DisplayName, siteMon.URL)
		}
		var dom *quickStartItem
		if domain != "" {
			dom = &quickStartItem{target: domain}
			if domainMon != nil {
				dom.uuid, dom.name = domainMon.UUID, defaultString(domainMon.DisplayName, domainMon.URL)
			}
		}

		missing := site.uuid == "" || (dom != nil && dom.uuid == "")
		if missing && !c.CanWrite() {
			var have []string
			if site.uuid != "" {
				have = append(have, "the uptime monitor")
			}
			if dom != nil && dom.uuid != "" {
				have = append(have, "the domain expiry monitor")
			}
			msg := fmt.Sprintf("%s is not fully monitored yet", target)
			if len(have) > 0 {
				msg += " (" + strings.Join(have, " and ") + " already exist)"
			}
			msg += ", but this AlertKick connection is read-only, so quick_start_monitor can't create anything. Reconnect AlertKick with write access (remove the connector and add it again, approving write access) and try again. Read tools such as list_monitors and list_alerts still work."
			return errorResult(msg)
		}

		https := strings.HasPrefix(target, "https://")
		if site.uuid == "" {
			name := strings.TrimSpace(in.DisplayName)
			if name == "" {
				name = defaultMonitorName(target)
			}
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
			uuid, gotName, err := createForQuickStart(c, payload)
			if err != nil {
				// Nothing useful happened yet: fail the call with the
				// friendly plan-limit / read-only text where it applies.
				return writeFailure(c, "Failed to create the uptime monitor", err)
			}
			site.uuid, site.name, site.created = uuid, defaultString(gotName, name), true
		}
		if dom != nil && dom.uuid == "" {
			payload := map[string]interface{}{
				"display_name":             dom.target + " domain expiry",
				"monitor_type":             "domain",
				"url":                      dom.target,
				"timeout_seconds":          30,
				"check_interval_seconds":   quickStartDomainInterval,
				"domain_expiry_alert_days": quickStartDomainAlertDays,
			}
			uuid, gotName, err := createForQuickStart(c, payload)
			if err != nil {
				// The uptime monitor is in place; report this part as a
				// note instead of failing the whole call.
				res, _, _ := writeFailure(c, "Failed to create the domain expiry monitor", err)
				dom.err = resultTextOf(res)
			} else {
				dom.uuid, dom.name, dom.created = uuid, defaultString(gotName, payload["display_name"].(string)), true
			}
		}

		siteState, domState := waitForFirstResults(ctx, c, site.uuid, domUUID(dom), https)
		routing := alertRoutingLine(c)
		return textResult(quickStartText(c, &site, dom, https, siteState, domState, routing))
	})
}

func domUUID(d *quickStartItem) string {
	if d == nil {
		return ""
	}
	return d.uuid
}

func resultTextOf(res *mcp.CallToolResult) string {
	var b strings.Builder
	for _, ct := range res.Content {
		if tc, ok := ct.(*mcp.TextContent); ok {
			b.WriteString(tc.Text)
		}
	}
	return b.String()
}

func createForQuickStart(c *client.Client, payload map[string]interface{}) (string, string, error) {
	data, err := c.CreateMonitor(payload)
	if err != nil {
		return "", "", err
	}
	var created struct {
		UUID        string `json:"uuid"`
		DisplayName string `json:"display_name"`
	}
	if jerr := json.Unmarshal(data, &created); jerr != nil || created.UUID == "" {
		return "", "", fmt.Errorf("unexpected create response: %s", string(data))
	}
	return created.UUID, created.DisplayName, nil
}

// waitForFirstResults polls the monitors until the uptime monitor has a
// first check and the domain monitor has an expiry date, or the budget
// runs out. Existing monitors that already have results return at once.
// Errors just end the wait: results are a bonus, never a failure.
func waitForFirstResults(ctx context.Context, c *client.Client, siteUUID, domainUUID string, https bool) (*client.MonitorState, *client.MonitorState) {
	var site, dom *client.MonitorState
	deadline := time.Now().Add(quickStartWaitBudget)
	for {
		if siteUUID != "" && (site == nil || site.LastCheckedAt == nil) {
			if st, err := c.GetMonitorState(siteUUID); err == nil {
				site = st
			}
		}
		if domainUUID != "" && (dom == nil || domainExpiry(dom) == "") {
			if st, err := c.GetMonitorState(domainUUID); err == nil {
				dom = st
			}
		}
		siteDone := siteUUID == "" || (site != nil && site.LastCheckedAt != nil)
		domDone := domainUUID == "" || (dom != nil && (domainExpiry(dom) != "" || (dom.LastCheckedAt != nil && dom.LastErrorMessage != "")))
		if (siteDone && domDone) || time.Now().Add(quickStartPollEvery).After(deadline) {
			return site, dom
		}
		select {
		case <-ctx.Done():
			return site, dom
		case <-time.After(quickStartPollEvery):
		}
	}
}

func domainExpiry(st *client.MonitorState) string {
	if st == nil || st.DomainInfo == nil {
		return ""
	}
	v, _ := st.DomainInfo["expiry_date"].(string)
	return v
}

func domainDaysRemaining(st *client.MonitorState) (int, bool) {
	if st == nil || st.DomainInfo == nil {
		return 0, false
	}
	switch v := st.DomainInfo["days_remaining"].(type) {
	case float64:
		return int(v), true
	}
	return 0, false
}

// alertRoutingLine reads the account's default escalation policy (the
// one the new monitors were given) and says who is emailed when an alert
// fires. Best-effort: lookups that fail fall back to a neutral sentence
// rather than a guess.
func alertRoutingLine(c *client.Client) string {
	const neutral = "Alerts: sent through the workspace's default escalation policy."
	settings, err := c.GetAccountSettings()
	if err != nil {
		return neutral
	}
	if settings.DefaultEscalationPolicyUUID == "" {
		return "Alerts: this workspace has no default escalation policy, so these monitors will not notify anyone yet. Set a default escalation policy in AlertKick (Settings) to get alert emails."
	}
	policy, err := c.GetEscalationPolicy(settings.DefaultEscalationPolicyUUID)
	if err != nil {
		return neutral
	}
	name := defaultString(policy.DisplayName, settings.DefaultEscalationPolicyName)
	trig := policy.DefaultNotifications.OnTrigger
	emailOn := false
	for _, ch := range trig.Channels {
		if ch == "email" {
			emailOn = true
		}
	}
	var who []string
	if trig.Enabled && emailOn {
		for _, r := range trig.Recipients {
			switch r.Type {
			case "email":
				who = append(who, r.Value)
			case "user":
				who = append(who, defaultString(r.Name, "a workspace user")+" (their account email)")
			case "roster":
				who = append(who, "whoever is on call for "+defaultString(r.Name, "a roster"))
			default:
				if r.Name != "" {
					who = append(who, r.Name)
				}
			}
		}
	}
	for _, l := range policy.EscalationLevels {
		if l.Deleted || l.Disabled || l.ActionType != "email" {
			continue
		}
		if e, _ := l.Entity["email"].(string); e != "" && !containsString(who, e) {
			who = append(who, e+" (escalation)")
		}
	}
	if len(who) == 0 {
		return fmt.Sprintf("Alerts: go to the default escalation policy %q, which has no email recipients on trigger. Add one in AlertKick to get alert emails.", name)
	}
	return fmt.Sprintf("Alert emails: %s, via the default escalation policy %q.", strings.Join(who, ", "), name)
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if strings.Contains(v, s) {
			return true
		}
	}
	return false
}

func quickStartText(c *client.Client, site *quickStartItem, dom *quickStartItem, https bool, siteState, domState *client.MonitorState, routing string) string {
	var b strings.Builder
	created := site.created || (dom != nil && dom.created)
	if created {
		fmt.Fprintf(&b, "AlertKick is now watching %s.\n\n", site.target)
	} else {
		fmt.Fprintf(&b, "%s is already monitored in AlertKick, so nothing new was created.\n\n", site.target)
	}
	verb := func(createdNow bool) string {
		if createdNow {
			return "created"
		}
		return "already existed"
	}

	b.WriteString("Set up:\n")
	fmt.Fprintf(&b, "- Website uptime: %s (id %s), %s. ", site.name, site.uuid, verb(site.created))
	if site.created {
		fmt.Fprintf(&b, "Checked every %d minutes; alerts after %d consecutive failures.\n", quickStartIntervalSeconds/60, quickStartFailures)
	} else {
		b.WriteString("Its existing settings are unchanged.\n")
	}
	switch {
	case !https:
		b.WriteString("- SSL certificate: not checked (http URL). Use an https:// address to add certificate expiry alerts.\n")
	case site.created:
		fmt.Fprintf(&b, "- SSL certificate: checked on the uptime monitor; alerts %d days before expiry.\n", quickStartSSLAlertDays)
	default:
		b.WriteString("- SSL certificate: whatever the existing uptime monitor has configured.\n")
	}
	switch {
	case dom == nil:
		b.WriteString("- Domain expiry: skipped (the address is an IP, not a domain name).\n")
	case dom.err != "":
		fmt.Fprintf(&b, "- Domain expiry for %s: not created. %s\n", dom.target, dom.err)
	default:
		fmt.Fprintf(&b, "- Domain expiry: %s (id %s), %s.", dom.name, dom.uuid, verb(dom.created))
		if dom.created {
			fmt.Fprintf(&b, " Checked daily; alerts %d days before the registration expires.", quickStartDomainAlertDays)
		}
		b.WriteString("\n")
	}

	b.WriteString("\nFirst results:\n")
	pending := false
	switch {
	case siteState == nil || siteState.LastCheckedAt == nil:
		b.WriteString("- Response time: first check not reported yet.\n")
		pending = true
	case siteState.LastErrorMessage != "" && siteState.Status != "up":
		fmt.Fprintf(&b, "- Response time: the first check failed: %s", siteState.LastErrorMessage)
		if siteState.LastStatusCode != nil && *siteState.LastStatusCode > 0 {
			fmt.Fprintf(&b, " (HTTP %d)", *siteState.LastStatusCode)
		}
		b.WriteString("\n")
	default:
		if siteState.LastResponseTimeMs != nil {
			fmt.Fprintf(&b, "- Response time: %d ms", *siteState.LastResponseTimeMs)
		} else {
			b.WriteString("- Response time: not reported")
		}
		if siteState.LastStatusCode != nil && *siteState.LastStatusCode > 0 {
			fmt.Fprintf(&b, " (HTTP %d", *siteState.LastStatusCode)
			if siteState.Status != "" {
				fmt.Fprintf(&b, ", %s", siteState.Status)
			}
			b.WriteString(")")
		}
		b.WriteString("\n")
	}
	if https {
		if siteState != nil && siteState.SSLCertDaysRemaining != nil {
			fmt.Fprintf(&b, "- SSL certificate: %d days left", *siteState.SSLCertDaysRemaining)
			if siteState.SSLCertExpiryDate != nil && len(*siteState.SSLCertExpiryDate) >= 10 {
				fmt.Fprintf(&b, " (expires %s)", (*siteState.SSLCertExpiryDate)[:10])
			}
			b.WriteString("\n")
		} else {
			b.WriteString("- SSL certificate: days left not reported yet.\n")
			pending = true
		}
	}
	if dom != nil && dom.uuid != "" {
		if exp := domainExpiry(domState); exp != "" {
			date := exp
			if len(date) >= 10 {
				date = date[:10]
			}
			fmt.Fprintf(&b, "- Domain expiry: %s", date)
			if days, ok := domainDaysRemaining(domState); ok {
				fmt.Fprintf(&b, " (%d days left)", days)
			}
			b.WriteString("\n")
		} else if domState != nil && domState.LastCheckedAt != nil && domState.LastErrorMessage != "" {
			fmt.Fprintf(&b, "- Domain expiry: lookup failed: %s\n", domState.LastErrorMessage)
		} else {
			b.WriteString("- Domain expiry: not reported yet.\n")
			pending = true
		}
	}
	if pending {
		b.WriteString("Values not reported yet appear after the first checks complete, usually within a few minutes; ask again later or use get_monitor.\n")
	}

	b.WriteString("\n" + routing + "\n")

	fmt.Fprintf(&b, "\nView in AlertKick:\n- Website: %s/monitors/%s\n", c.PublicUIBaseURL(), site.uuid)
	if dom != nil && dom.uuid != "" {
		fmt.Fprintf(&b, "- Domain: %s/monitors/%s\n", c.PublicUIBaseURL(), dom.uuid)
	}
	b.WriteString("\nGood next steps: create_heartbeat for cron jobs, add_server for a Linux server.")
	return b.String()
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

// findQuickStartMonitors pages through the workspace's monitors once,
// looking for an http/api monitor on the same URL and a domain monitor on
// the same registrable domain. The api has no URL filter on
// /monitors/all, so this is client-side.
func findQuickStartMonitors(c *client.Client, target, domain string) (site, dom *client.MonitorSummary, err error) {
	want := urlMatchKey(target)
	for page := 1; page <= quickStartMaxPages; page++ {
		res, err := c.ListMonitorsPage(page, quickStartPageSize)
		if err != nil {
			return nil, nil, err
		}
		for i := range res.Results {
			m := res.Results[i]
			switch m.MonitorType {
			case "http", "api":
				if site == nil && urlMatchKey(m.URL) == want {
					site = &m
				}
			case "domain":
				if dom == nil && domain != "" && registrableDomainOf(m.URL) == domain {
					dom = &m
				}
			}
		}
		if (site != nil && (dom != nil || domain == "")) || !res.HasNext || len(res.Results) == 0 {
			return site, dom, nil
		}
	}
	return site, dom, nil
}

// registrableDomainOf reduces a URL or host to the name the registry
// holds (https://www.example.co.uk/x -> example.co.uk), the same reduction
// the api's domain checker applies before its RDAP lookup
// (scheduler/monitor_check_domain.go registrableDomain). "" for IPs or
// anything without a public suffix.
func registrableDomainOf(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return ""
	}
	host := strings.TrimSuffix(u.Hostname(), ".")
	if host == "" || net.ParseIP(host) != nil {
		return ""
	}
	d, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return ""
	}
	return d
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
