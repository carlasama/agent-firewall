package proxy

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/carlasama/agent-firewall/internal/benchutil"
	"github.com/carlasama/agent-firewall/internal/pipeline"
	"github.com/carlasama/agent-firewall/internal/policy"
)

func osMkdirTemp() (string, error) { return os.MkdirTemp("", "agent-firewall-test-") }

// These benchmarks run the same allowed call directly, through the firewall
// with no policy, and through the firewall with the example policies, all in
// memory. The differences are what the firewall adds: one extra JSON-RPC hop,
// the pipeline and the Cedar decision, without network noise.

var benchArgs = map[string]any{"id": "1"}

func BenchmarkCallDirect(b *testing.B) {
	up, _ := startFake(b, "fake")
	ctx := context.Background()
	args := mustJSON(benchArgs)
	samples := benchutil.NewSamples(1 << 18)
	b.ReportAllocs()
	for b.Loop() {
		start := time.Now()
		if _, err := up.Call(ctx, "read_email", args); err != nil {
			b.Fatal(err)
		}
		samples.Add(time.Since(start))
	}
	samples.Report(b)
}

func benchViaProxy(b *testing.B, d pipeline.Decider) {
	up, _ := startFake(b, "fake")
	agent := connectAgent(b, newProxy(b, d, up))
	ctx := context.Background()
	params := &mcp.CallToolParams{Name: "read_email", Arguments: benchArgs}
	samples := benchutil.NewSamples(1 << 18)
	b.ReportAllocs()
	for b.Loop() {
		start := time.Now()
		res, err := agent.CallTool(ctx, params)
		if err != nil || res.IsError {
			b.Fatalf("call failed: %v %v", err, res)
		}
		samples.Add(time.Since(start))
	}
	samples.Report(b)
}

func BenchmarkCallViaProxy(b *testing.B) { benchViaProxy(b, pipeline.AllowAll) }

func BenchmarkCallViaProxyWithPolicies(b *testing.B) {
	e, err := policy.Load("../../policies/examples", map[string][]string{
		"read_email": {"untrusted_source"}, "fetch_url": {"untrusted_source"},
		"send_email": {"sensitive"}, "delete_file": {"sensitive"},
	})
	if err != nil {
		b.Fatal(err)
	}
	benchViaProxy(b, e)
}
