// Package proxy is the MCP transport layer of the firewall.
//
// Towards the agent it is an MCP server; towards each upstream it is an MCP
// client. At start-up it lists every upstream's tools and re-exposes them, so
// the agent sees one server. Every tools/call goes through the pipeline before
// it reaches an upstream.
//
// Only tools are proxied. Resources, prompts and completions are not exposed
// at all (see docs/adr/0003-tools-only.md), so there is no path around
// the pipeline.
package proxy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/carlasama/agent-firewall/internal/pipeline"
)

// ServerImpl identifies the firewall to the agent.
var ServerImpl = &mcp.Implementation{Name: "agent-firewall", Version: "0.1.0"}

// Route maps an exposed tool name to where it really lives.
type Route struct {
	Upstream Upstream
	Tool     string // name on the upstream
}

// Proxy holds the agent-facing server and its routing table.
type Proxy struct {
	server    *mcp.Server
	pipeline  *pipeline.Pipeline
	routes    map[string]Route
	log       *slog.Logger
	upstreams []Upstream
	header    string

	sessions sync.Map // *mcp.ServerSession → generated session id, for transports without one
}

// Options configures New.
type Options struct {
	// Prefixes maps upstream name → prefix added to its tool names.
	Prefixes map[string]string
	// SessionHeader names the HTTP header that carries the agent session id.
	// Defaults to X-Agent-Session.
	SessionHeader string
	Log           *slog.Logger
}

// New lists the tools of every upstream and registers them on a new server.
// Two tools ending up with the same exposed name is an error: silently letting
// one shadow the other would route calls to the wrong server.
func New(ctx context.Context, p *pipeline.Pipeline, upstreams []Upstream, opts Options) (*Proxy, error) {
	if opts.Log == nil {
		opts.Log = slog.New(slog.DiscardHandler)
	}
	px := &Proxy{
		server:    mcp.NewServer(ServerImpl, nil),
		pipeline:  p,
		routes:    map[string]Route{},
		upstreams: upstreams,
		log:       opts.Log,
		header:    opts.SessionHeader,
	}
	if px.header == "" {
		px.header = DefaultSessionHeader
	}
	for _, u := range upstreams {
		tools, err := u.Tools(ctx)
		if err != nil {
			return nil, err
		}
		for _, t := range tools {
			exposed := opts.Prefixes[u.Name()] + t.Name
			if prev, dup := px.routes[exposed]; dup {
				return nil, fmt.Errorf("tool %q is exposed by both %s and %s; set a prefix on one of them",
					exposed, prev.Upstream.Name(), u.Name())
			}
			route := Route{Upstream: u, Tool: t.Name}
			if err := px.register(exposed, t, route); err != nil {
				return nil, fmt.Errorf("upstream %s: tool %s: %w", u.Name(), t.Name, err)
			}
			px.routes[exposed] = route
		}
		px.log.Info("upstream ready", "upstream", u.Name(), "tools", len(tools))
	}
	return px, nil
}

// Server is the agent-facing MCP server, to run on any transport.
func (px *Proxy) Server() *mcp.Server { return px.server }

// Routes returns a copy of the routing table.
func (px *Proxy) Routes() map[string]Route {
	out := make(map[string]Route, len(px.routes))
	for k, v := range px.routes {
		out[k] = v
	}
	return out
}

func (px *Proxy) register(exposed string, t *mcp.Tool, route Route) (err error) {
	// Server.AddTool panics on an input schema that is not an object; an
	// upstream we do not control must not crash the firewall.
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("rejected by MCP server: %v", r)
		}
	}()
	tool := &mcp.Tool{
		Name:         exposed,
		Title:        t.Title,
		Description:  t.Description,
		InputSchema:  t.InputSchema,
		OutputSchema: t.OutputSchema,
		Annotations:  t.Annotations,
	}
	px.server.AddTool(tool, px.handler(route))
	return nil
}

func (px *Proxy) handler(route Route) mcp.ToolHandler {
	return func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		call := pipeline.ToolCall{
			ID:        pipeline.NewCallID(),
			SessionID: px.sessionID(req),
			Upstream:  route.Upstream.Name(),
			Tool:      route.Tool,
			At:        time.Now().UTC(),
		}
		if req.Params != nil {
			call.Args = req.Params.Arguments
		}
		res, err := px.pipeline.Handle(ctx, call, func(ctx context.Context) (*mcp.CallToolResult, error) {
			return route.Upstream.Call(ctx, route.Tool, call.Args)
		})
		if err != nil {
			// Do not pass upstream internals to the agent; the log has them.
			return nil, errors.New("upstream call failed (call_id " + call.ID + ")")
		}
		return res, nil
	}
}

// DefaultSessionHeader carries the agent session id over HTTP.
const DefaultSessionHeader = "X-Agent-Session"

// sessionID identifies the agent session (docs/adr/0008-session-identity.md):
//
//   - HTTP with the session header: "hdr:<value>", if the value is valid;
//   - HTTP without it: "mcp:<transport session id>", if the transport has one;
//   - stdio: an id generated once per connection.
//
// An empty result means "unknown", and the pipeline denies the call. The
// prefixes keep a header value from impersonating a transport id.
func (px *Proxy) sessionID(req *mcp.CallToolRequest) string {
	ss := req.Session
	if req.Extra != nil && req.Extra.Header != nil {
		if v := req.Extra.Header.Get(px.header); v != "" {
			if !validSessionID(v) {
				return ""
			}
			return "hdr:" + v
		}
		if ss != nil && ss.ID() != "" {
			return "mcp:" + ss.ID()
		}
		return ""
	}
	if ss == nil {
		return ""
	}
	if id := ss.ID(); id != "" {
		return "mcp:" + id
	}
	if id, ok := px.sessions.Load(ss); ok {
		return id.(string)
	}
	id, _ := px.sessions.LoadOrStore(ss, "local-"+pipeline.NewCallID())
	return id.(string)
}

// Close closes every upstream.
func (px *Proxy) Close() error {
	var errs []error
	for _, u := range px.upstreams {
		errs = append(errs, u.Close())
	}
	return errors.Join(errs...)
}

// validSessionID accepts 1 to 128 characters from a conservative set, so ids
// are safe to log, store and show to approvers.
func validSessionID(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '-' || r == '_' || r == '.' || r == ':' || r == '@':
		default:
			return false
		}
	}
	return true
}
