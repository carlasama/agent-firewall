// Command agent-firewall is an MCP proxy that applies policy to every tool call
// an AI agent makes.
//
//	agent-firewall [serve] -config firewall.yaml
//	agent-firewall audit     -config firewall.yaml [-session id] [-decision deny] [-since 1h] ...
//	agent-firewall approvals -config firewall.yaml [-watch]
//	agent-firewall approve   -config firewall.yaml <call id>
//	agent-firewall deny      -config firewall.yaml <call id>
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/carlasama/agent-firewall/internal/approval"
	"github.com/carlasama/agent-firewall/internal/audit"
	"github.com/carlasama/agent-firewall/internal/budget"
	"github.com/carlasama/agent-firewall/internal/config"
	"github.com/carlasama/agent-firewall/internal/pipeline"
	"github.com/carlasama/agent-firewall/internal/policy"
	"github.com/carlasama/agent-firewall/internal/proxy"
	"github.com/carlasama/agent-firewall/internal/redisx"
	"github.com/carlasama/agent-firewall/internal/taint"
	"github.com/carlasama/agent-firewall/internal/telemetry"
)

func main() {
	args := os.Args[1:]
	cmd := "serve"
	if len(args) > 0 {
		switch args[0] {
		case "serve", "audit", "approvals", "approve", "deny":
			cmd, args = args[0], args[1:]
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var err error
	switch cmd {
	case "audit":
		err = runAudit(ctx, args, os.Stdout)
	case "approvals":
		err = runApprovals(ctx, args, os.Stdout)
	case "approve", "deny":
		err = runResolve(ctx, cmd == "approve", args, os.Stdout)
	default:
		err = runServe(ctx, args)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "agent-firewall:", err)
		os.Exit(1)
	}
}

func runServe(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	cfgPath := fs.String("config", "firewall.yaml", "path to the configuration file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	// Always stderr: in stdio mode stdout is the MCP stream.
	log, err := telemetry.NewLogger(os.Stderr, cfg.Log.Level, cfg.Log.Format)
	if err != nil {
		return err
	}

	engine, err := policy.Load(cfg.Policies.Path, cfg.Tools.Classes())
	if err != nil {
		return err
	}
	log.Info("policies loaded", "path", cfg.Policies.Path, "count", engine.Len())

	metrics := telemetry.NewMetrics()
	sinks := []pipeline.OutcomeSink{metrics}

	var store *audit.Store
	if cfg.Audit.DatabaseURL == "" {
		log.Warn("AUDIT DISABLED: audit.database_url is empty; decisions are only logged")
	} else {
		openCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		store, err = audit.Open(openCtx, cfg.Audit.DatabaseURL, audit.WriterOptions{Buffer: cfg.Audit.Buffer, Log: log})
		cancel()
		if err != nil {
			return err
		}
		defer func() {
			flushCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := store.Close(flushCtx); err != nil {
				log.Error("audit flush on shutdown", "error", err)
			}
			log.Info("audit closed", "written", store.Written(), "dropped", store.Dropped())
		}()
		sinks = append(sinks, store)
		metrics.GaugeFunc("agent_firewall_audit_dropped_records", "Audit records lost (buffer full or rejected).",
			func() float64 { return float64(store.Dropped()) })
		log.Info("audit enabled")
	}

	checks := map[string]func(context.Context) error{}
	if store != nil {
		checks["audit database"] = store.Ping
	}
	popts := pipeline.Options{Log: log, Sinks: sinks, ApprovalTimeout: cfg.Approval.Timeout}

	if b := cfg.Budget; b.Enabled() {
		costs := make(map[string]int64, len(b.ToolCostsUSD))
		for tool, usd := range b.ToolCostsUSD {
			costs[tool] = config.Micros(usd)
		}
		openCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		lim, err := budget.Open(openCtx, b.RedisURL, budget.Config{
			MaxCalls: b.MaxCalls, MaxCostMicros: config.Micros(b.MaxCostUSD), Window: b.Window,
			DefaultCostMicros: config.Micros(b.DefaultCostUSD), ToolCostMicros: costs,
		})
		cancel()
		if err != nil {
			return err
		}
		defer lim.Close()
		popts.Budget = lim
		checks["budget redis"] = lim.Ping
		log.Info("budget enabled", "max_calls", b.MaxCalls, "max_cost_usd", b.MaxCostUSD, "window", b.Window.String())
	} else {
		log.Warn("budget disabled: budget.redis_url is empty")
	}

	if untrusted := cfg.Tools.UntrustedSources; len(untrusted) > 0 {
		t := cfg.Taint
		var store taint.Store
		if t.RedisURL != "" {
			openCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			client, err := redisx.Open(openCtx, t.RedisURL)
			cancel()
			if err != nil {
				return fmt.Errorf("taint: %w", err)
			}
			rs := taint.NewRedis(client, t.MaxPerSession, t.TTL, 500*time.Millisecond)
			defer rs.Close()
			checks["taint redis"] = rs.Ping
			store = rs
		} else {
			store = taint.NewMemory(t.MaxPerSession, t.TTL)
			log.Warn("taint fingerprints are kept in memory: they are lost on restart (set taint.redis_url to keep them)")
		}
		popts.Taint = taint.New(store, taint.Config{
			Untrusted: untrusted, NGram: t.NGramSize, MinMatches: t.MinNGramMatches, TextPercent: t.TextOverlapPercent,
		})
		log.Info("taint tracking enabled", "untrusted_sources", untrusted, "store", map[bool]string{true: "redis", false: "memory"}[t.RedisURL != ""])
	} else {
		log.Warn("taint tracking disabled: tools.untrusted_sources is empty")
	}

	if a := cfg.Approval; a.Enabled() {
		stopControl, approver, err := startApproval(a, log)
		if err != nil {
			return err
		}
		defer stopControl()
		popts.Approver = approver
	} else {
		log.Warn("approval disabled: calls that need approval will be denied")
	}

	if cfg.Metrics.Addr != "" {
		srv := &http.Server{Addr: cfg.Metrics.Addr, Handler: metricsMux(metrics, checks), ReadHeaderTimeout: 10 * time.Second}
		go func() {
			if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Error("metrics server", "error", err)
			}
		}()
		defer srv.Close()
		log.Info("metrics listening", "addr", cfg.Metrics.Addr)
	}

	upstreams := make([]proxy.Upstream, 0, len(cfg.Upstreams))
	prefixes := map[string]string{}
	closeAll := func() {
		for _, u := range upstreams {
			_ = u.Close()
		}
	}
	for _, u := range cfg.Upstreams {
		dialCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		up, err := proxy.Dial(dialCtx, u.Name, proxy.TransportFor(u))
		cancel()
		if err != nil {
			closeAll()
			return err
		}
		upstreams = append(upstreams, up)
		prefixes[u.Name] = u.Prefix
	}

	pl := pipeline.New(engine, popts)
	px, err := proxy.New(ctx, pl, upstreams, proxy.Options{Prefixes: prefixes, SessionHeader: cfg.Session.Header, Log: log})
	if err != nil {
		closeAll()
		return err
	}
	defer px.Close()

	switch cfg.Listen.Mode {
	case "stdio":
		log.Info("serving MCP over stdio")
		err := px.Server().Run(ctx, &mcp.StdioTransport{})
		if errors.Is(err, context.Canceled) {
			return nil
		}
		return err
	default: // http; config validation rejects anything else
		return serveHTTP(ctx, cfg.Listen, px.Server(), log)
	}
}

// metricsMux serves /metrics and /healthz. Health fails when any configured
// dependency (audit database, budget Redis) is unreachable.
func metricsMux(m *telemetry.Metrics, checks map[string]func(context.Context) error) *http.ServeMux {
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", m.Handler())
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		for name, ping := range checks {
			if err := ping(ctx); err != nil {
				http.Error(w, name+" unreachable", http.StatusServiceUnavailable)
				return
			}
		}
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}

// startApproval starts the control server (approval API and Slack callbacks)
// and returns the broker that the pipeline uses as its Approver.
func startApproval(a config.Approval, log *slog.Logger) (stop func(), approver pipeline.Approver, err error) {
	var notifiers []approval.Notifier
	var slack *approval.Slack
	if a.Slack.Enabled() {
		slack, err = approval.NewSlack(approval.SlackConfig{
			BotToken: a.Slack.BotToken, Channel: a.Slack.Channel,
			SigningSecret: a.Slack.SigningSecret, Approvers: a.Slack.Approvers, Log: log,
		})
		if err != nil {
			return nil, nil, err
		}
		notifiers = append(notifiers, slack)
	}
	broker := approval.NewBroker(log, true, notifiers...)

	mux := http.NewServeMux()
	approval.ControlHandler(mux, broker, a.Control.Token)
	if slack != nil {
		slack.Attach(broker)
		mux.HandleFunc("POST /slack/interactions", slack.InteractionsHandler())
	}
	srv := &http.Server{Addr: a.Control.Addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	ln, err := net.Listen("tcp", a.Control.Addr)
	if err != nil {
		return nil, nil, fmt.Errorf("approval control server: %w", err)
	}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("approval control server", "error", err)
		}
	}()
	log.Info("approval enabled", "control_addr", a.Control.Addr, "slack", slack != nil, "timeout", a.Timeout.String())
	return func() { _ = srv.Close() }, broker, nil
}

func serveHTTP(ctx context.Context, l config.Listen, server *mcp.Server, log *slog.Logger) error {
	mux := http.NewServeMux()
	mux.Handle(l.Path, mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, nil))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })

	srv := &http.Server{Addr: l.Addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	log.Info("serving MCP over streamable HTTP", "addr", l.Addr, "path", l.Path)

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	}
}
