package telemetry

import (
	"bytes"
	"context"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/carlasama/agent-firewall/internal/pipeline"
)

func scrape(t *testing.T, m *Metrics) string {
	t.Helper()
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	body, _ := io.ReadAll(rec.Body)
	return string(body)
}

func TestMetricsRecord(t *testing.T) {
	m := NewMetrics()
	ctx := context.Background()
	m.Record(ctx, pipeline.Outcome{
		Call:    pipeline.ToolCall{Tool: "read_email", Upstream: "fake"},
		Verdict: pipeline.Verdict{Decision: pipeline.Allow}, Forwarded: true,
		DecisionLatency: 5 * time.Microsecond, UpstreamLatency: time.Millisecond,
	})
	m.Record(ctx, pipeline.Outcome{
		Call:    pipeline.ToolCall{Tool: "send_email", Upstream: "fake"},
		Verdict: pipeline.Verdict{Decision: pipeline.Deny},
	})
	m.Record(ctx, pipeline.Outcome{
		Call:    pipeline.ToolCall{Tool: "fetch_url", Upstream: "fake"},
		Verdict: pipeline.Verdict{Decision: pipeline.Deny, PolicyIDs: []string{"fetch-no-internal-network"}},
		Err:     "boom",
	})
	m.Record(ctx, pipeline.Outcome{
		Call:     pipeline.ToolCall{Tool: "delete_file", Upstream: "fake"},
		Verdict:  pipeline.Verdict{Decision: pipeline.Deny},
		Approval: &pipeline.ApprovalOutcome{Result: pipeline.ApprovalResult{TimedOut: true}, Wait: 2 * time.Minute},
	})
	m.Record(ctx, pipeline.Outcome{
		Call:     pipeline.ToolCall{Tool: "fetch_url", Upstream: "fake", Taint: pipeline.TaintState{Enabled: true, Fields: map[string][]string{"url": {"host"}}}},
		Verdict:  pipeline.Verdict{Decision: pipeline.Allow},
		Withheld: true,
	})
	m.GaugeFunc("agent_firewall_audit_dropped", "test", func() float64 { return 7 })

	body := scrape(t, m)
	for _, want := range []string{
		`agent_firewall_decisions_total{decision="allow",tool="read_email"} 1`,
		`agent_firewall_decisions_total{decision="deny",tool="send_email"} 1`,
		`agent_firewall_blocks_by_policy_total{policy="default-deny"} 2`,
		`agent_firewall_blocks_by_policy_total{policy="fetch-no-internal-network"} 1`,
		`agent_firewall_decision_duration_seconds_count 5`,
		`agent_firewall_upstream_duration_seconds_count{upstream="fake"} 1`,
		`agent_firewall_errors_total{stage="decision"} 1`,
		`agent_firewall_audit_dropped 7`,
		`agent_firewall_approvals_total{result="timed_out"} 1`,
		`agent_firewall_approval_wait_seconds_count 1`,
		`agent_firewall_tainted_calls_total{decision="allow",tool="fetch_url"} 1`,
		`agent_firewall_withheld_outputs_total{tool="fetch_url"} 1`,
		`go_goroutines`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics lack %q", want)
		}
	}
}

func TestNewLogger(t *testing.T) {
	var buf bytes.Buffer
	l, err := NewLogger(&buf, "warn", "text")
	if err != nil {
		t.Fatal(err)
	}
	l.Info("hidden")
	l.Warn("shown")
	if strings.Contains(buf.String(), "hidden") || !strings.Contains(buf.String(), "shown") {
		t.Errorf("level not applied: %q", buf.String())
	}
	if _, err := NewLogger(&buf, "loud", "json"); err == nil {
		t.Error("bad level accepted")
	}
	if _, err := NewLogger(&buf, "info", "xml"); err == nil {
		t.Error("bad format accepted")
	}
}
