package pipeline

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func okResult(text string) *mcp.CallToolResult {
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: text}}}
}

func testCall() ToolCall {
	return ToolCall{ID: "c1", SessionID: "s1", Upstream: "fake", Tool: "send_email", Args: json.RawMessage(`{"to":"a@b.c"}`)}
}

// countingExec records whether the upstream was reached.
type countingExec struct{ calls int }

func (c *countingExec) run(context.Context) (*mcp.CallToolResult, error) {
	c.calls++
	return okResult("sent"), nil
}

func TestAllowForwards(t *testing.T) {
	exec := &countingExec{}
	res, err := New(AllowAll, nil).Handle(context.Background(), testCall(), exec.run)
	if err != nil {
		t.Fatal(err)
	}
	if exec.calls != 1 || res.IsError {
		t.Fatalf("calls=%d isError=%v", exec.calls, res.IsError)
	}
}

// TestFailClosed is the core safety property: every way the decision step can
// go wrong must result in the upstream never being called.
func TestFailClosed(t *testing.T) {
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()

	tests := []struct {
		name    string
		ctx     context.Context
		decider Decider
	}{
		{"explicit deny", context.Background(), DeciderFunc(func(context.Context, ToolCall) (Verdict, error) {
			return Verdict{Decision: Deny, Reason: "nope", PolicyIDs: []string{"p1"}}, nil
		})},
		{"decider error even with allow", context.Background(), DeciderFunc(func(context.Context, ToolCall) (Verdict, error) {
			return Verdict{Decision: Allow}, errors.New("redis down")
		})},
		{"decider panic", context.Background(), DeciderFunc(func(context.Context, ToolCall) (Verdict, error) {
			panic("boom")
		})},
		{"unknown decision", context.Background(), DeciderFunc(func(context.Context, ToolCall) (Verdict, error) {
			return Verdict{Decision: "maybe"}, nil
		})},
		{"zero verdict", context.Background(), DeciderFunc(func(context.Context, ToolCall) (Verdict, error) {
			return Verdict{}, nil
		})},
		{"approval without approver", context.Background(), DeciderFunc(func(context.Context, ToolCall) (Verdict, error) {
			return Verdict{Decision: RequireApproval}, nil
		})},
		{"cancelled context", cancelled, AllowAll},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			exec := &countingExec{}
			res, err := New(tt.decider, nil).Handle(tt.ctx, testCall(), exec.run)
			if err != nil {
				t.Fatalf("blocked call must not be a protocol error, got %v", err)
			}
			if exec.calls != 0 {
				t.Fatal("upstream was called")
			}
			if !res.IsError {
				t.Fatal("blocked result must have isError set")
			}
			text := res.Content[0].(*mcp.TextContent).Text
			if !strings.HasPrefix(text, "Blocked by Agent Firewall") {
				t.Errorf("unexpected message %q", text)
			}
		})
	}
}

func TestBlockedMessageNamesPolicies(t *testing.T) {
	d := DeciderFunc(func(context.Context, ToolCall) (Verdict, error) {
		return Verdict{Decision: Deny, Reason: "exfiltration", PolicyIDs: []string{"no-external-email"}}, nil
	})
	res, _ := New(d, nil).Handle(context.Background(), testCall(), (&countingExec{}).run)
	if text := res.Content[0].(*mcp.TextContent).Text; !strings.Contains(text, "no-external-email") {
		t.Errorf("message %q does not name the policy", text)
	}
}

func TestUpstreamErrorPropagates(t *testing.T) {
	want := errors.New("connection reset")
	_, err := New(AllowAll, nil).Handle(context.Background(), testCall(), func(context.Context) (*mcp.CallToolResult, error) {
		return nil, want
	})
	if !errors.Is(err, want) {
		t.Fatalf("err = %v, want %v", err, want)
	}
}

type recordingObserver struct {
	seen []string
	err  error
}

func (r *recordingObserver) Observe(_ context.Context, c ToolCall, _ *mcp.CallToolResult) error {
	r.seen = append(r.seen, c.ID)
	return r.err
}

func TestObserversSeeOnlyForwardedCalls(t *testing.T) {
	obs := &recordingObserver{}
	deny := DeciderFunc(func(context.Context, ToolCall) (Verdict, error) { return Verdict{Decision: Deny}, nil })

	_, _ = New(deny, nil, obs).Handle(context.Background(), testCall(), (&countingExec{}).run)
	if len(obs.seen) != 0 {
		t.Fatal("observer saw a blocked call")
	}
	_, _ = New(AllowAll, nil, obs).Handle(context.Background(), testCall(), (&countingExec{}).run)
	if len(obs.seen) != 1 {
		t.Fatalf("observer saw %d calls, want 1", len(obs.seen))
	}
}

func TestObserverErrorStillReturnsResult(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&buf, nil))
	obs := &recordingObserver{err: errors.New("taint store down")}
	res, err := New(AllowAll, log, obs).Handle(context.Background(), testCall(), (&countingExec{}).run)
	if err != nil || res.IsError {
		t.Fatalf("res=%v err=%v", res, err)
	}
	if !strings.Contains(buf.String(), "taint store down") {
		t.Errorf("observer error not logged: %s", buf.String())
	}
}

func TestLogLineHasNoArguments(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&buf, nil))
	_, _ = New(AllowAll, log).Handle(context.Background(), testCall(), (&countingExec{}).run)

	var line map[string]any
	if err := json.Unmarshal(buf.Bytes(), &line); err != nil {
		t.Fatalf("log is not one JSON line: %v\n%s", err, buf.String())
	}
	for _, k := range []string{"call_id", "session", "tool", "decision", "decision_latency", "upstream_latency"} {
		if _, ok := line[k]; !ok {
			t.Errorf("log missing %q", k)
		}
	}
	if strings.Contains(buf.String(), "a@b.c") {
		t.Error("arguments leaked into the log")
	}
}

func TestNewCallIDUnique(t *testing.T) {
	seen := map[string]bool{}
	for range 1000 {
		id := NewCallID()
		if len(id) != 16 || seen[id] {
			t.Fatalf("bad or repeated id %q", id)
		}
		seen[id] = true
	}
}

func BenchmarkHandleAllowAll(b *testing.B) {
	p := New(AllowAll, nil)
	call := testCall()
	exec := func(context.Context) (*mcp.CallToolResult, error) { return okResult("x"), nil }
	ctx := context.Background()
	b.ReportAllocs()
	for b.Loop() {
		_, _ = p.Handle(ctx, call, exec)
	}
}
