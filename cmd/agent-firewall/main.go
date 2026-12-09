// Command agent-firewall is an MCP proxy that applies policy to every tool call
// an AI agent makes.
//
//	agent-firewall -config firewall.yaml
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

	"github.com/carlasama/agent-firewall/internal/config"
	"github.com/carlasama/agent-firewall/internal/pipeline"
	"github.com/carlasama/agent-firewall/internal/policy"
	"github.com/carlasama/agent-firewall/internal/proxy"
	"github.com/carlasama/agent-firewall/internal/telemetry"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "agent-firewall:", err)
		os.Exit(1)
	}
}

func run() error {
	cfgPath := flag.String("config", "firewall.yaml", "path to the configuration file")
	flag.Parse()

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	// Always stderr: in stdio mode stdout is the MCP stream.
	log, err := telemetry.NewLogger(os.Stderr, cfg.Log.Level, cfg.Log.Format)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	upstreams := make([]proxy.Upstream, 0, len(cfg.Upstreams))
	prefixes := map[string]string{}
	for _, u := range cfg.Upstreams {
		dialCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		up, err := proxy.Dial(dialCtx, u.Name, proxy.TransportFor(u))
		cancel()
		if err != nil {
			for _, done := range upstreams {
				_ = done.Close()
			}
			return err
		}
		upstreams = append(upstreams, up)
		prefixes[u.Name] = u.Prefix
	}

	engine, err := policy.Load(cfg.Policies.Path, cfg.Tools.Classes())
	if err != nil {
		return err
	}
	log.Info("policies loaded", "path", cfg.Policies.Path, "count", engine.Len())

	pl := pipeline.New(engine, pipeline.Options{Log: log})
	px, err := proxy.New(ctx, pl, upstreams, proxy.Options{Prefixes: prefixes, Log: log})
	if err != nil {
		for _, u := range upstreams {
			_ = u.Close()
		}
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
