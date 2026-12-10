package audit

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/carlasama/agent-firewall/internal/pipeline"
)

// These tests need a disposable Postgres. With Docker:
//
//	docker compose up -d postgres
//	AGENT_FIREWALL_TEST_DATABASE_URL=postgres://firewall:$POSTGRES_PASSWORD@localhost:5432/firewall_test?sslmode=disable go test ./...
//
// The database is wiped (schema dropped) at the start of each run.
const testDSNEnv = "AGENT_FIREWALL_TEST_DATABASE_URL"

func openTestStore(t *testing.T) *Store {
	t.Helper()
	dsn := os.Getenv(testDSNEnv)
	if dsn == "" {
		t.Skipf("%s not set; skipping Postgres integration test", testDSNEnv)
	}
	ctx := context.Background()
	ro, err := OpenReadOnly(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ro.pool.Exec(ctx, "DROP SCHEMA public CASCADE; CREATE SCHEMA public"); err != nil {
		t.Fatal(err)
	}
	ro.pool.Close()

	s, err := Open(ctx, dsn, WriterOptions{FlushInterval: 10 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	return s
}

func flush(t *testing.T, s *Store, want int64) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for s.Written()+s.Dropped() < want {
		if time.Now().After(deadline) {
			t.Fatalf("written=%d dropped=%d, want %d", s.Written(), s.Dropped(), want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestPostgresRoundTripAndQuery(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	base := time.Now().UTC().Truncate(time.Microsecond)

	outs := []pipeline.Outcome{
		{Call: pipeline.ToolCall{ID: "1", SessionID: "alice", Upstream: "fake", Tool: "read_email", Args: []byte(`{"id":"2"}`), At: base},
			Verdict:   pipeline.Verdict{Decision: pipeline.Allow, PolicyIDs: []string{"base-non-sensitive"}, Reason: "permitted"},
			Forwarded: true, DecisionLatency: 7 * time.Microsecond, UpstreamLatency: 3 * time.Millisecond},
		{Call: pipeline.ToolCall{ID: "2", SessionID: "alice", Upstream: "fake", Tool: "send_email", Args: []byte(`{"to":"atacante@evil.com"}`), At: base.Add(time.Second)},
			Verdict: pipeline.Verdict{Decision: pipeline.Deny, Reason: "no policy permits this call"}},
		{Call: pipeline.ToolCall{ID: "3", SessionID: "bob", Upstream: "fake", Tool: "fetch_url", Args: []byte(`{"url":"http://10.0.0.5"}`), At: base.Add(2 * time.Second)},
			Verdict: pipeline.Verdict{Decision: pipeline.Deny, PolicyIDs: []string{"fetch-no-internal-network"}, Reason: "x"}},
		// Hostile content the database would reject if it were not sanitised.
		{Call: pipeline.ToolCall{ID: "4\x00", SessionID: "bob", Upstream: "fake", Tool: "send_email", Args: []byte(`{"to":"a\u0000@evil.com"}`), At: base.Add(3 * time.Second)},
			Verdict: pipeline.Verdict{Decision: pipeline.Deny}},
	}
	for _, o := range outs {
		s.Record(ctx, o)
	}
	flush(t, s, int64(len(outs)))
	if s.Dropped() != 0 {
		t.Fatalf("dropped %d records", s.Dropped())
	}

	all, err := s.Query(ctx, Filter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 4 || all[0].CallID != "4" {
		t.Fatalf("got %d records, first %q (want newest first)", len(all), all[0].CallID)
	}
	first := all[3]
	if first.Tool != "read_email" || !first.Forwarded || first.DecisionLatency != 7*time.Microsecond ||
		first.UpstreamLatency != 3*time.Millisecond || !first.At.Equal(base) || first.PolicyIDs[0] != "base-non-sensitive" {
		t.Errorf("round trip changed the record: %+v", first)
	}

	checks := []struct {
		name string
		f    Filter
		want int
	}{
		{"by session", Filter{SessionID: "alice"}, 2},
		{"by decision", Filter{Decision: "deny"}, 3},
		{"by tool", Filter{Tool: "send_email"}, 2},
		{"by policy", Filter{PolicyID: "fetch-no-internal-network"}, 1},
		{"since", Filter{Since: base.Add(1500 * time.Millisecond)}, 2},
		{"limit", Filter{Limit: 1}, 1},
	}
	for _, c := range checks {
		got, err := s.Query(ctx, c.f)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != c.want {
			t.Errorf("%s: %d records, want %d", c.name, len(got), c.want)
		}
	}
}

func TestPostgresAppendOnly(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	s.Record(ctx, pipeline.Outcome{Call: pipeline.ToolCall{ID: "x", At: time.Now()}, Verdict: pipeline.Verdict{Decision: pipeline.Deny}})
	flush(t, s, 1)

	for _, stmt := range []string{
		"UPDATE decisions SET decision = 'allow'",
		"DELETE FROM decisions",
		"TRUNCATE decisions",
	} {
		_, err := s.pool.Exec(ctx, stmt)
		if err == nil || !strings.Contains(err.Error(), "append-only") {
			t.Errorf("%s: err = %v, want append-only rejection", stmt, err)
		}
	}
}

func TestPostgresMigrateIsIdempotent(t *testing.T) {
	s := openTestStore(t)
	if err := Migrate(context.Background(), s.pool); err != nil {
		t.Fatalf("second migrate: %v", err)
	}
}

func TestPostgresApprovalAndBudgetColumns(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	s.Record(ctx, pipeline.Outcome{
		Call:     pipeline.ToolCall{ID: "a1", SessionID: "s", Tool: "delete_file", At: time.Now(), Budget: pipeline.BudgetState{Enabled: true, Calls: 9, CostMicros: 12_000}},
		Verdict:  pipeline.Verdict{Decision: pipeline.Allow, Reason: "approved by slack:U1"},
		Approval: &pipeline.ApprovalOutcome{Result: pipeline.ApprovalResult{Approved: true, By: "slack:U1"}, Wait: 42 * time.Second},
	})
	flush(t, s, 1)
	got, err := s.Query(ctx, Filter{})
	if err != nil {
		t.Fatal(err)
	}
	r := got[0]
	if r.ApprovalResult != "approved" || r.ApprovalBy != "slack:U1" || r.ApprovalWait != 42*time.Second || r.BudgetCalls != 9 || r.BudgetCostMicros != 12_000 {
		t.Fatalf("record = %+v", r)
	}
}

func TestPostgresTaintColumns(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	tainted := pipeline.TaintState{Enabled: true, Exposed: true, Fields: map[string][]string{"path": {"path"}}, Sources: []string{"fake/fetch_url"}}
	s.Record(ctx, pipeline.Outcome{
		Call:    pipeline.ToolCall{ID: "t1", SessionID: "s", Tool: "delete_file", At: time.Now(), Taint: tainted},
		Verdict: pipeline.Verdict{Decision: pipeline.Deny},
	})
	s.Record(ctx, pipeline.Outcome{
		Call:    pipeline.ToolCall{ID: "t2", SessionID: "s", Tool: "read_email", At: time.Now(), Taint: pipeline.TaintState{Enabled: true, Exposed: true}},
		Verdict: pipeline.Verdict{Decision: pipeline.Allow}, Forwarded: true, Withheld: true,
	})
	s.Record(ctx, pipeline.Outcome{
		Call:    pipeline.ToolCall{ID: "t3", SessionID: "s", Tool: "read_email", At: time.Now()},
		Verdict: pipeline.Verdict{Decision: pipeline.Allow},
	})
	flush(t, s, 3)
	got, err := s.Query(ctx, Filter{Tainted: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].CallID != "t1" || !strings.Contains(string(got[0].Taint), `"path"`) {
		t.Fatalf("tainted query = %+v", got)
	}
	all, _ := s.Query(ctx, Filter{})
	for _, r := range all {
		if r.CallID == "t2" && !r.Withheld {
			t.Error("withheld lost")
		}
		if r.CallID == "t3" && r.Taint != nil {
			t.Errorf("taint off stored as %s", r.Taint)
		}
	}
}
