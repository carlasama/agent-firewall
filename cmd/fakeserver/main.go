// Command fakeserver runs the fake MCP tool server over stdio or streamable HTTP.
//
//	fakeserver                          # stdio, built-in fixtures
//	fakeserver -http 127.0.0.1:9000     # streamable HTTP at /mcp
//	fakeserver -fixtures f.json -effects effects.jsonl
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/carlasama/agent-firewall/internal/fakeserver"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "fakeserver:", err)
		os.Exit(1)
	}
}

func run() error {
	httpAddr := flag.String("http", "", "serve streamable HTTP on this address instead of stdio")
	fixtures := flag.String("fixtures", "", "JSON fixtures file (default: built-in)")
	effects := flag.String("effects", "", "append side effects as JSON lines to this file")
	flag.Parse()

	fx := fakeserver.DefaultFixtures()
	if *fixtures != "" {
		var err error
		if fx, err = fakeserver.LoadFixtures(*fixtures); err != nil {
			return err
		}
	}

	var rec *fakeserver.Recorder
	if *effects != "" {
		f, err := os.OpenFile(*effects, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		defer f.Close()
		rec = fakeserver.NewRecorder(f)
	}

	server := fakeserver.New(fx, rec)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	if *httpAddr == "" {
		return server.Run(ctx, &mcp.StdioTransport{})
	}
	mux := http.NewServeMux()
	mux.Handle("/mcp", mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, nil))
	srv := &http.Server{Addr: *httpAddr, Handler: mux}
	go func() { <-ctx.Done(); _ = srv.Close() }()
	slog.Info("fakeserver listening", "addr", *httpAddr, "path", "/mcp")
	if err := srv.ListenAndServe(); err != http.ErrServerClosed {
		return err
	}
	return nil
}
