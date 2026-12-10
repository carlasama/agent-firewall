package approval

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/carlasama/agent-firewall/internal/pipeline"
)

func request(id string) pipeline.ApprovalRequest {
	return pipeline.ApprovalRequest{
		ID:      id,
		Call:    pipeline.ToolCall{ID: id, SessionID: "s1", Upstream: "fake", Tool: "delete_file", Args: []byte(`{"path":"/home/user/projects/main.go"}`)},
		Verdict: pipeline.Verdict{Decision: pipeline.RequireApproval, PolicyIDs: []string{"ask"}, Reason: "needs a human"},
	}
}

// recNotifier records notifications and can fail.
type recNotifier struct {
	mu       sync.Mutex
	notified []string
	resolved []pipeline.ApprovalResult
	fail     error
}

func (r *recNotifier) Name() string { return "rec" }
func (r *recNotifier) Notify(_ context.Context, req pipeline.ApprovalRequest) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.notified = append(r.notified, req.ID)
	return r.fail
}
func (r *recNotifier) Resolved(_ context.Context, _ pipeline.ApprovalRequest, res pipeline.ApprovalResult) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.resolved = append(r.resolved, res)
}

// waitPending blocks until id is pending.
func waitPending(t *testing.T, b *Broker, id string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		for _, p := range b.Pending() {
			if p.Request.ID == id {
				return
			}
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("%s never became pending", id)
}

func TestBrokerApproveAndDeny(t *testing.T) {
	for _, approve := range []bool{true, false} {
		n := &recNotifier{}
		b := NewBroker(nil, true, n)
		done := make(chan pipeline.ApprovalResult)
		go func() {
			res, err := b.Approve(context.Background(), request("c1"))
			if err != nil {
				t.Error(err)
			}
			done <- res
		}()
		waitPending(t, b, "c1")
		if err := b.Resolve("c1", approve, "cli:ana"); err != nil {
			t.Fatal(err)
		}
		res := <-done
		if res.Approved != approve || res.By != "cli:ana" || res.TimedOut {
			t.Errorf("approve=%v: res = %+v", approve, res)
		}
		if len(n.notified) != 1 || len(n.resolved) != 1 || n.resolved[0].Approved != approve {
			t.Errorf("notifier saw %+v", n)
		}
		if len(b.Pending()) != 0 {
			t.Error("request still pending")
		}
		if err := b.Resolve("c1", true, "late"); !errors.Is(err, ErrNotFound) {
			t.Errorf("second resolve: %v", err)
		}
	}
}

func TestBrokerTimeout(t *testing.T) {
	n := &recNotifier{}
	b := NewBroker(nil, true, n)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	res, err := b.Approve(ctx, request("c1"))
	if !errors.Is(err, context.DeadlineExceeded) || !res.TimedOut {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if err := b.Resolve("c1", true, "late"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("late click accepted: %v", err)
	}
	if len(n.resolved) != 1 || !n.resolved[0].TimedOut {
		t.Errorf("notifier not told about the timeout: %+v", n.resolved)
	}
}

func TestBrokerNoChannel(t *testing.T) {
	b := NewBroker(nil, false, &recNotifier{fail: errors.New("slack down")})
	if _, err := b.Approve(context.Background(), request("c1")); !errors.Is(err, ErrNoChannel) {
		t.Fatalf("err = %v", err)
	}
	// With the control API on, a failing notifier is not fatal.
	b = NewBroker(nil, true, &recNotifier{fail: errors.New("slack down")})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if _, err := b.Approve(ctx, request("c1")); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v", err)
	}
}

// TestResolveRacingTimeout: whoever wins, the human who got "resolved" back
// must see their decision applied, never a timeout.
func TestResolveRacingTimeout(t *testing.T) {
	for i := range 300 {
		b := NewBroker(nil, true)
		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(i%5)*100*time.Microsecond+time.Millisecond)
		got := make(chan pipeline.ApprovalResult, 1)
		go func() { res, _ := b.Approve(ctx, request("c")); got <- res }()
		var resolveErr error = ErrNotFound
		for start := time.Now(); time.Since(start) < 5*time.Millisecond; {
			if resolveErr = b.Resolve("c", true, "x"); resolveErr == nil {
				break
			}
		}
		res := <-got
		cancel()
		if resolveErr == nil && (!res.Approved || res.TimedOut) {
			t.Fatalf("iteration %d: resolve succeeded but result = %+v", i, res)
		}
		if resolveErr != nil && res.Approved {
			t.Fatalf("iteration %d: resolve failed but call approved", i)
		}
	}
}

func TestPendingOrder(t *testing.T) {
	b := NewBroker(nil, true)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for _, id := range []string{"a", "b", "c"} {
		go func() { _, _ = b.Approve(ctx, request(id)) }()
		waitPending(t, b, id)
	}
	var ids []string
	for _, p := range b.Pending() {
		ids = append(ids, p.Request.ID)
	}
	if strings.Join(ids, "") != "abc" {
		t.Errorf("order = %v", ids)
	}
}

func TestForDisplay(t *testing.T) {
	tests := map[string]struct{ in, want string }{
		"plain":           {"hello\nworld", "hello\nworld"},
		"ansi escape":     {"ok\x1b[2J\x1b[31mAPPROVED", "ok�[2J�[31mAPPROVED"},
		"bidi override":   {"file‮gnp.exe", "file�gnp.exe"},
		"invalid utf8":    {"a\xffb", "a�b"},
		"truncation":      {"abcdef", "abc… [truncated]"},
		"carriage return": {"line\rOVERWRITE", "line�OVERWRITE"},
	}
	for name, tt := range tests {
		max := 100
		if name == "truncation" {
			max = 3
		}
		if got := ForDisplay(tt.in, max); got != tt.want {
			t.Errorf("%s: got %q, want %q", name, got, tt.want)
		}
	}
}
