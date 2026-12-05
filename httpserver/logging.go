package httpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Access and tool-call logging. One JSON object per line on stdout so the
// Docker log tail (Alloy -> VictoriaLogs) gets structured fields without a
// parse stage; the api container uses the same shape ("_msg":"request").
//
// Health probes are skipped: Traefik and the fleet poll them constantly and
// they carry no operator signal.

var jsonLog = json.NewEncoder(os.Stdout)

type statusRecorder struct {
	http.ResponseWriter
	status int
	bytes  int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	n, err := r.ResponseWriter.Write(b)
	r.bytes += n
	return n, err
}

// Flush keeps streaming (SSE) responses working through the recorder.
func (r *statusRecorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func isHealthPath(p string) bool {
	return p == "/healthz" || p == "/livez" || p == "/readyz"
}

// claimsHolder lets requireAuth report the verified claims back to
// withAccessLog. requireAuth runs inside the mux and hands the claims to a
// derived request context, which the outer access-log middleware never sees;
// the holder is a pointer shared by both.
type claimsHolder struct {
	claims *AccessClaims
}

// withAccessLog logs every non-health HTTP request. Tenant/user come from
// the verified claims requireAuth stores in the claimsHolder, so an
// unauthenticated 401 logs with empty tenant fields.
func withAccessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isHealthPath(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		start := time.Now()
		rpc := peekRPC(r)
		rec := &statusRecorder{ResponseWriter: w}
		holder := &claimsHolder{}
		next.ServeHTTP(rec, r.WithContext(context.WithValue(r.Context(), claimsHolderKey, holder)))

		entry := map[string]any{
			"msg":          "request",
			"level":        "info",
			"time":         start.UTC().Format(time.RFC3339),
			"method":       r.Method,
			"request_url":  r.URL.RequestURI(),
			"status_code":  rec.status,
			"bytes":        rec.bytes,
			"process_time": float64(time.Since(start).Microseconds()) / 1000.0, // ms
			"client_ip":    clientIP(r),
			"user_agent":   r.UserAgent(),
		}
		if c := holder.claims; c != nil {
			entry["tenant"] = c.Subdomain
			entry["username"] = c.Username
			entry["client_id"] = c.ClientID
			entry["scope"] = c.Scope
		}
		for k, v := range rpc {
			entry[k] = v
		}
		if rec.status >= 500 {
			entry["level"] = "error"
		} else if rec.status >= 400 {
			entry["level"] = "warn"
		}
		if err := jsonLog.Encode(entry); err != nil {
			log.Printf("access log encode: %v", err)
		}
	})
}

// maxRPCPeek caps how much of a POST /mcp body is buffered to read the
// JSON-RPC method. Real messages are a few hundred bytes; a bigger body is
// passed through untouched and logged without rpc fields.
const maxRPCPeek = 64 << 10

// rpcMessage is the part of a JSON-RPC message the access log reads. Params
// are only looked at for the two methods below, and only for names and
// versions: tool and prompt ARGUMENTS are never logged.
type rpcMessage struct {
	Method string `json:"method"`
	Params struct {
		Name            string `json:"name"`
		ProtocolVersion string `json:"protocolVersion"`
		ClientInfo      struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"clientInfo"`
	} `json:"params"`
}

// peekRPC reads the JSON-RPC method(s) of a POST /mcp body for the access
// log and puts the body back for the SDK. Without it the log could not tell
// initialize, tools/list, prompts/get and notifications apart, so there was
// no way to see where a new connector session stopped (2026-12: 37 of 37
// connector signups made no tool call). Fields set:
//   - rpc_method: the method, comma-joined for a batch; "response" for a
//     client reply to a server request (no method)
//   - initialize: client_name, client_version, protocol_version
//   - prompts/get and tools/call: rpc_name (the prompt or tool name)
func peekRPC(r *http.Request) map[string]any {
	if r.Method != http.MethodPost || r.URL.Path != "/mcp" || r.Body == nil {
		return nil
	}
	buf, err := io.ReadAll(io.LimitReader(r.Body, maxRPCPeek+1))
	r.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(buf), r.Body), r.Body}
	if err != nil || len(buf) > maxRPCPeek {
		return nil
	}
	var msgs []rpcMessage
	trimmed := bytes.TrimSpace(buf)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		if json.Unmarshal(trimmed, &msgs) != nil {
			return nil
		}
	} else {
		var m rpcMessage
		if json.Unmarshal(trimmed, &m) != nil {
			return nil
		}
		msgs = []rpcMessage{m}
	}
	out := map[string]any{}
	methods := make([]string, 0, len(msgs))
	for _, m := range msgs {
		if m.Method == "" {
			methods = append(methods, "response")
			continue
		}
		methods = append(methods, m.Method)
		switch m.Method {
		case "initialize":
			out["client_name"] = capField(m.Params.ClientInfo.Name)
			out["client_version"] = capField(m.Params.ClientInfo.Version)
			out["protocol_version"] = capField(m.Params.ProtocolVersion)
		case "prompts/get", "tools/call":
			out["rpc_name"] = capField(m.Params.Name)
		}
	}
	out["rpc_method"] = capField(strings.Join(methods, ","))
	return out
}

// capField keeps client-supplied strings from bloating a log line.
func capField(s string) string {
	if len(s) > 100 {
		return s[:100]
	}
	return s
}

// clientIP prefers the edge-supplied X-Forwarded-For (Traefik sets it; the
// first hop is the caller) and falls back to the socket peer.
func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		if i := strings.IndexByte(xff, ','); i > 0 {
			return strings.TrimSpace(xff[:i])
		}
		return strings.TrimSpace(xff)
	}
	if rip := r.Header.Get("X-Real-Ip"); rip != "" {
		return rip
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// toolCallLogger is an MCP receiving middleware that records every
// tools/call ("tool_call") and prompts/get ("prompt_get") with its
// outcome. Arguments are deliberately NOT logged: they
// can carry customer monitor URLs, hostnames and free-text.
func toolCallLogger(claims *AccessClaims) mcp.Middleware {
	return func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if method != "tools/call" && method != "prompts/get" {
				return next(ctx, method, req)
			}
			start := time.Now()
			res, err := next(ctx, method, req)

			msg := "tool_call"
			if method == "prompts/get" {
				msg = "prompt_get"
			}
			entry := map[string]any{
				"msg":          msg,
				"level":        "info",
				"time":         start.UTC().Format(time.RFC3339),
				"process_time": float64(time.Since(start).Microseconds()) / 1000.0, // ms
				"tenant":       claims.Subdomain,
				"username":     claims.Username,
				"client_id":    claims.ClientID,
			}
			if ctr, ok := req.(*mcp.CallToolRequest); ok && ctr.Params != nil {
				entry["tool"] = ctr.Params.Name
			}
			if gpr, ok := req.(*mcp.GetPromptRequest); ok && gpr.Params != nil {
				entry["prompt"] = gpr.Params.Name
			}
			switch {
			case err != nil:
				entry["level"] = "error"
				entry["outcome"] = "protocol_error"
				entry["error"] = err.Error()
			default:
				entry["outcome"] = "ok"
				if ctres, ok := res.(*mcp.CallToolResult); ok && ctres != nil && ctres.IsError {
					entry["level"] = "warn"
					entry["outcome"] = "tool_error"
				}
			}
			if encErr := jsonLog.Encode(entry); encErr != nil {
				log.Printf("tool log encode: %v", encErr)
			}
			return res, err
		}
	}
}
