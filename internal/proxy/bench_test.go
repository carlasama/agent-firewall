package proxy

import (
	"context"
	"os"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/carlasama/agent-firewall/internal/pipeline"
)

func osMkdirTemp() (string, error) { return os.MkdirTemp("", "agent-firewall-test-") }

// The two benchmarks below run the same call with and without the firewall in
// between, all in memory. The difference between them is the overhead the
// proxy adds (one extra JSON-RPC hop plus the pipeline), without network noise.
// The p95 target in the project brief is measured separately in phase 2, once
// there is a real decision to make.

var benchArgs = map[string]any{"id": "1"}

func BenchmarkCallDirect(b *testing.B) {
	up, _ := startFake(b, "fake")
	ctx := context.Background()
	args := mustJSON(benchArgs)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := up.Call(ctx, "read_email", args); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCallViaProxy(b *testing.B) {
	up, _ := startFake(b, "fake")
	agent := connectAgent(b, newProxy(b, pipeline.AllowAll, up))
	ctx := context.Background()
	params := &mcp.CallToolParams{Name: "read_email", Arguments: benchArgs}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := agent.CallTool(ctx, params); err != nil {
			b.Fatal(err)
		}
	}
}
