package pipeline

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type fakeTaint struct {
	state     TaintState
	checkErr  error
	recordErr error
	panicOn   string // "check" or "record"
	recorded  []string
}

func (f *fakeTaint) Check(context.Context, ToolCall) (TaintState, error) {
	if f.panicOn == "check" {
		panic("boom")
	}
	return f.state, f.checkErr
}

func (f *fakeTaint) Record(_ context.Context, c ToolCall, _ *mcp.CallToolResult) error {
	if f.panicOn == "record" {
		panic("boom")
	}
	f.recorded = append(f.recorded, c.Tool)
	return f.recordErr
}

func TestDeciderSeesTaint(t *testing.T) {
	st := TaintState{Enabled: true, Exposed: true, Fields: map[string][]string{"path": {"path"}}, Sources: []string{"fake/fetch_url"}}
	var seen TaintState
	d := DeciderFunc(func(_ context.Context, c ToolCall) (Verdict, error) {
		seen = c.Taint
		return Verdict{Decision: Allow}, nil
	})
	_, _, out := run(t, d, Options{Taint: &fakeTaint{state: st}}, ToolCall{ID: "1", SessionID: "s", Tool: "delete_file"})
	if !seen.Tainted() || seen.Sources[0] != "fake/fetch_url" || !out.Call.Taint.Tainted() {
		t.Fatalf("decider saw %+v, outcome %+v", seen, out.Call.Taint)
	}
}

func TestTaintCheckFailureDenies(t *testing.T) {
	for _, ft := range []*fakeTaint{{checkErr: errors.New("redis down")}, {panicOn: "check"}} {
		blocked, ran, out := run(t, AllowAll, Options{Taint: ft}, ToolCall{ID: "1", SessionID: "s", Tool: "x"})
		if !blocked || ran || !strings.Contains(out.Verdict.Reason, "taint tracking unavailable") || out.Err == "" {
			t.Errorf("%+v: blocked=%v ran=%v out=%+v", ft, blocked, ran, out)
		}
	}
}

// If the output of a call cannot be recorded, the call has run but the agent
// must not see the output.
func TestTaintRecordFailureWithholdsOutput(t *testing.T) {
	for _, ft := range []*fakeTaint{{recordErr: errors.New("too big")}, {panicOn: "record"}} {
		exec := &countingExec{}
		sink := &capturingSink{}
		res, err := New(AllowAll, Options{Taint: ft, Sinks: []OutcomeSink{sink}}).
			Handle(context.Background(), ToolCall{ID: "1", SessionID: "s", Tool: "fetch_url"}, exec.run)
		if err != nil {
			t.Fatal(err)
		}
		text := res.Content[0].(*mcp.TextContent).Text
		if exec.calls != 1 || !res.IsError || !strings.Contains(text, "withheld") {
			t.Errorf("calls=%d res=%q", exec.calls, text)
		}
		if o := sink.last; !o.Withheld || !o.Forwarded || !strings.Contains(o.Err, "taint record") {
			t.Errorf("outcome = %+v", o)
		}
	}
}

func TestBlockedCallsAreNotRecorded(t *testing.T) {
	ft := &fakeTaint{}
	deny := DeciderFunc(func(context.Context, ToolCall) (Verdict, error) { return Verdict{Decision: Deny}, nil })
	run(t, deny, Options{Taint: ft}, ToolCall{ID: "1", SessionID: "s", Tool: "fetch_url"})
	run(t, AllowAll, Options{Taint: ft}, ToolCall{ID: "2", SessionID: "s", Tool: "read_email"})
	if len(ft.recorded) != 1 || ft.recorded[0] != "read_email" {
		t.Fatalf("recorded = %v", ft.recorded)
	}
}
