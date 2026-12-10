package proxy

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/carlasama/agent-firewall/internal/benchutil"
	"github.com/carlasama/agent-firewall/internal/budget"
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

func benchViaProxy(b *testing.B, d pipeline.Decider) { benchViaProxyOpts(b, d, pipeline.Options{}) }

func benchViaProxyOpts(b *testing.B, d pipeline.Decider, opts pipeline.Options) {
	up, _ := startFake(b, "fake")
	px, err := New(context.Background(), pipeline.New(d, opts), []Upstream{up}, Options{})
	if err != nil {
		b.Fatal(err)
	}
	agent := connectAgent(b, px)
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
	benchViaProxy(b, examplePolicies(b))
}

// BenchmarkCallViaProxyWithPoliciesAndBudget adds the session budget: two Redis
// round trips per call (Peek and Consume). It needs a real Redis, set
// AGENT_FIREWALL_TEST_REDIS_URL; the numbers depend on where Redis runs.
func BenchmarkCallViaProxyWithPoliciesAndBudget(b *testing.B) {
	url := os.Getenv("AGENT_FIREWALL_TEST_REDIS_URL")
	if url == "" {
		b.Skip("AGENT_FIREWALL_TEST_REDIS_URL not set")
	}
	lim, err := budget.Open(context.Background(), url, budget.Config{MaxCalls: 1 << 62, Window: time.Hour})
	if err != nil {
		b.Fatal(err)
	}
	defer lim.Close()
	benchViaProxyOpts(b, examplePolicies(b), pipeline.Options{Budget: lim})
}

func examplePolicies(b *testing.B) *policy.Engine {
	e, err := policy.Load("../../policies/examples", map[string][]string{
		"read_email": {"untrusted_source"}, "fetch_url": {"untrusted_source"},
		"send_email": {"sensitive"}, "delete_file": {"sensitive"},
	})
	if err != nil {
		b.Fatal(err)
	}
	return e
}
