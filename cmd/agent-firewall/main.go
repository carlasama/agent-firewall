// Command agent-firewall is an MCP proxy that applies policy to every tool call
// an AI agent makes.
//
//	agent-firewall [serve] -config firewall.yaml
//	agent-firewall audit   -config firewall.yaml [-session id] [-decision deny] [-since 1h] ...
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/carlasama/agent-firewall/internal/audit"
	"github.com/carlasama/agent-firewall/internal/config"
	"github.com/carlasama/agent-firewall/internal/pipeline"
	"github.com/carlasama/agent-firewall/internal/policy"
	"github.com/carlasama/agent-firewall/internal/proxy"
	"github.com/carlasama/agent-firewall/internal/telemetry"
)

func main() {
	args := os.Args[1:]
	cmd := "serve"
	if len(args) > 0 && (args[0] == "serve" || args[0] == "audit") {
		cmd, args = args[0], args[1:]
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var err error
	switch cmd {
	case "audit":
		err = runAudit(ctx, args, os.Stdout)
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

	if cfg.Metrics.Addr != "" {
		srv := &http.Server{Addr: cfg.Metrics.Addr, Handler: metricsMux(metrics, store), ReadHeaderTimeout: 10 * time.Second}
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

	pl := pipeline.New(engine, pipeline.Options{Log: log, Sinks: sinks})
	px, err := proxy.New(ctx, pl, upstreams, proxy.Options{Prefixes: prefixes, Log: log})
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

// metricsMux serves /metrics and /healthz. Health fails when the audit store
// is configured but unreachable.
func metricsMux(m *telemetry.Metrics, store *audit.Store) *http.ServeMux {
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", m.Handler())
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		if store != nil {
			ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
			defer cancel()
			if err := store.Ping(ctx); err != nil {
				http.Error(w, "audit database unreachable", http.StatusServiceUnavailable)
				return
			}
		}
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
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
