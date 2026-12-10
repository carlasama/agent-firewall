package audit

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/carlasama/agent-firewall/internal/pipeline"
)

func outcome(id string, args string) pipeline.Outcome {
	return pipeline.Outcome{
		Call:    pipeline.ToolCall{ID: id, SessionID: "s", Upstream: "fake", Tool: "send_email", Args: json.RawMessage(args), At: time.Now()},
		Verdict: pipeline.Verdict{Decision: pipeline.Deny, PolicyIDs: []string{"p1"}, Reason: "r"},
	}
}

func TestFromOutcomeSanitises(t *testing.T) {
	tests := []struct {
		name, args string
		check      func(json.RawMessage) bool
	}{
		{"valid kept", `{"to":"a@b.c"}`, func(a json.RawMessage) bool { return string(a) == `{"to":"a@b.c"}` }},
		{"empty becomes object", ``, func(a json.RawMessage) bool { return string(a) == `{}` }},
		{"invalid wrapped", `{bad`, func(a json.RawMessage) bool { return strings.Contains(string(a), "_invalid_json") && json.Valid(a) }},
		{"escaped NUL replaced", `{"x":"a\u0000b"}`, func(a json.RawMessage) bool { return !strings.Contains(string(a), `\u0000`) && json.Valid(a) }},
		{"huge truncated", `{"x":"` + strings.Repeat("a", MaxArgsBytes) + `"}`, func(a json.RawMessage) bool {
			return strings.Contains(string(a), `"_truncated":true`) && strings.Contains(string(a), "sha256")
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := FromOutcome(outcome("c", tt.args))
			if !tt.check(r.Args) {
				t.Errorf("args = %.200s", r.Args)
			}
		})
	}

	o := outcome("c\x00id", `{}`)
	o.Call.SessionID = "bad\xffutf8"
	o.Verdict.Reason = "nul\x00here"
	r := FromOutcome(o)
	if strings.ContainsRune(r.CallID, 0) || strings.ContainsRune(r.Reason, 0) || !strings.Contains(r.SessionID, "�") {
		t.Errorf("text not cleaned: %q %q %q", r.CallID, r.Reason, r.SessionID)
	}
}

// fakeStore records inserts and can reject chosen records.
type fakeStore struct {
	mu        sync.Mutex
	batches   [][]Record
	ones      []Record
	rejectIDs map[string]bool
	delay     time.Duration
}

func (f *fakeStore) insertBatch(_ context.Context, recs []Record) error {
	time.Sleep(f.delay)
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range recs {
		if f.rejectIDs[r.CallID] {
			return errors.New("batch rejected")
		}
	}
	f.batches = append(f.batches, append([]Record(nil), recs...))
	return nil
}

func (f *fakeStore) insertOne(_ context.Context, r Record) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.rejectIDs[r.CallID] {
		return errors.New("row rejected")
	}
	f.ones = append(f.ones, r)
	return nil
}

func (f *fakeStore) total() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := len(f.ones)
	for _, b := range f.batches {
		n += len(b)
	}
	return n
}

func closeWriter(t *testing.T, w *Writer) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := w.Close(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestWriterBatches(t *testing.T) {
	store := &fakeStore{}
	w := newWriter(store, WriterOptions{BatchSize: 10, FlushInterval: time.Hour})
	for i := range 25 {
		w.Record(context.Background(), outcome(string(rune('a'+i)), `{}`))
	}
	closeWriter(t, w) // flushes the partial batch of 5
	if store.total() != 25 || w.Written() != 25 || w.Dropped() != 0 {
		t.Fatalf("total=%d written=%d dropped=%d", store.total(), w.Written(), w.Dropped())
	}
	if len(store.batches) != 3 || len(store.batches[0]) != 10 {
		t.Errorf("batch sizes wrong: %d batches", len(store.batches))
	}
}

func TestWriterFlushesOnInterval(t *testing.T) {
	store := &fakeStore{}
	w := newWriter(store, WriterOptions{BatchSize: 100, FlushInterval: 10 * time.Millisecond})
	defer closeWriter(t, w)
	w.Record(context.Background(), outcome("a", `{}`))
	deadline := time.Now().Add(2 * time.Second)
	for store.total() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("partial batch never flushed")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestWriterIsolatesBadRecord(t *testing.T) {
	store := &fakeStore{rejectIDs: map[string]bool{"bad": true}}
	w := newWriter(store, WriterOptions{BatchSize: 3, FlushInterval: time.Hour})
	for _, id := range []string{"a", "bad", "c"} {
		w.Record(context.Background(), outcome(id, `{}`))
	}
	closeWriter(t, w)
	if w.Written() != 2 || w.Dropped() != 1 || len(store.ones) != 2 {
		t.Fatalf("written=%d dropped=%d ones=%d", w.Written(), w.Dropped(), len(store.ones))
	}
}

func TestWriterDropsWhenFullInsteadOfBlocking(t *testing.T) {
	store := &fakeStore{delay: 200 * time.Millisecond}
	w := newWriter(store, WriterOptions{Buffer: 2, BatchSize: 1, FlushInterval: time.Hour})
	start := time.Now()
	for i := range 20 {
		w.Record(context.Background(), outcome(string(rune('a'+i)), `{}`))
	}
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("Record blocked for %v", elapsed)
	}
	closeWriter(t, w)
	if w.Dropped() == 0 || w.Written()+w.Dropped() != 20 {
		t.Fatalf("written=%d dropped=%d", w.Written(), w.Dropped())
	}
}

func TestWriterRecordAfterCloseIsDropped(t *testing.T) {
	w := newWriter(&fakeStore{}, WriterOptions{})
	closeWriter(t, w)
	w.Record(context.Background(), outcome("late", `{}`)) // must not panic
	if w.Dropped() != 1 {
		t.Fatalf("dropped = %d", w.Dropped())
	}
	closeWriter(t, w) // idempotent
}

func TestFilterBuild(t *testing.T) {
	q, args := Filter{}.build()
	if strings.Contains(q, "WHERE") || len(args) != 1 || args[0] != 100 {
		t.Errorf("empty filter: %s %v", q, args)
	}
	since := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	q, args = Filter{SessionID: "s", Tool: "t", Decision: "deny", PolicyID: "p", Since: since, Limit: 50_000}.build()
	for _, want := range []string{"session_id = $1", "tool = $2", "decision = $3", "$4 = ANY(policy_ids)", "created_at >= $5", "LIMIT $6"} {
		if !strings.Contains(q, want) {
			t.Errorf("query lacks %q: %s", want, q)
		}
	}
	if args[len(args)-1] != 10_000 {
		t.Errorf("limit not capped: %v", args[len(args)-1])
	}
	// Values never appear in the SQL text.
	if strings.Contains(q, "deny") {
		t.Errorf("value interpolated into SQL: %s", q)
	}
}

func TestFromOutcomeApprovalAndBudget(t *testing.T) {
	cases := []struct {
		res  pipeline.ApprovalResult
		want string
	}{
		{pipeline.ApprovalResult{Approved: true, By: "slack:U1"}, "approved"},
		{pipeline.ApprovalResult{By: "cli:ana"}, "denied"},
		{pipeline.ApprovalResult{TimedOut: true}, "timed_out"},
		{pipeline.ApprovalResult{}, "failed"},
	}
	for _, c := range cases {
		o := outcome("c", `{}`)
		o.Approval = &pipeline.ApprovalOutcome{Result: c.res, Wait: 3 * time.Second}
		o.Call.Budget = pipeline.BudgetState{Enabled: true, Calls: 4, CostMicros: 7000}
		r := FromOutcome(o)
		if r.ApprovalResult != c.want || r.ApprovalWait != 3*time.Second || r.BudgetCalls != 4 || r.BudgetCostMicros != 7000 {
			t.Errorf("%+v → %+v", c.res, r)
		}
	}
	if r := FromOutcome(outcome("c", `{}`)); r.ApprovalResult != "" || r.BudgetCalls != 0 {
		t.Errorf("no approval or budget: %+v", r)
	}
}

func TestFromOutcomeTaint(t *testing.T) {
	o := outcome("c", `{}`)
	o.Call.Taint = pipeline.TaintState{Enabled: true, Exposed: true,
		Fields: map[string][]string{"pa\x00th": {"path"}}, Sources: []string{"fake/fetch_url"}, TextOverlap: 12}
	o.Withheld = true
	r := FromOutcome(o)
	if !r.Withheld || !json.Valid(r.Taint) || strings.Contains(string(r.Taint), `\u0000`) || !strings.Contains(string(r.Taint), "fake/fetch_url") {
		t.Fatalf("taint = %s withheld = %v", r.Taint, r.Withheld)
	}
	if r := FromOutcome(outcome("c", `{}`)); r.Taint != nil {
		t.Errorf("taint off but recorded: %s", r.Taint)
	}
	if q, _ := (Filter{Tainted: true}).build(); !strings.Contains(q, "taint ? 'fields'") {
		t.Errorf("tainted filter: %s", q)
	}
}
