package pipeline

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeBudget allows up to max consumes per session.
type fakeBudget struct {
	mu       sync.Mutex
	used     map[string]int64
	max      int64
	peekErr  error
	consErr  error
	consumed []string
}

func (f *fakeBudget) state(s string) BudgetState {
	return BudgetState{Enabled: true, Calls: f.used[s], MaxCalls: f.max}
}

func (f *fakeBudget) Peek(_ context.Context, s string) (BudgetState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.state(s), f.peekErr
}

func (f *fakeBudget) Consume(_ context.Context, s, tool string) (BudgetState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.consErr != nil {
		return BudgetState{}, f.consErr
	}
	if f.used == nil {
		f.used = map[string]int64{}
	}
	if f.used[s]+1 > f.max {
		return f.state(s), ErrBudgetExceeded
	}
	f.used[s]++
	f.consumed = append(f.consumed, tool)
	return f.state(s), nil
}

func needsApproval() Decider {
	return DeciderFunc(func(context.Context, ToolCall) (Verdict, error) {
		return Verdict{Decision: RequireApproval, PolicyIDs: []string{"ask"}, Reason: "needs a human"}, nil
	})
}

type approverFunc func(ctx context.Context, r ApprovalRequest) (ApprovalResult, error)

func (f approverFunc) Approve(ctx context.Context, r ApprovalRequest) (ApprovalResult, error) {
	return f(ctx, r)
}

type capturingSink struct{ last Outcome }

func (c *capturingSink) Record(_ context.Context, o Outcome) { c.last = o }

func run(t *testing.T, d Decider, opts Options, call ToolCall) (blocked, ran bool, out Outcome) {
	t.Helper()
	sink := &capturingSink{}
	opts.Sinks = append(opts.Sinks, sink)
	exec := &countingExec{}
	res, err := New(d, opts).Handle(context.Background(), call, exec.run)
	if err != nil {
		t.Fatalf("unexpected protocol error: %v", err)
	}
	return res.IsError && exec.calls == 0, exec.calls > 0, sink.last
}

func TestNoSessionDenies(t *testing.T) {
	c := testCall()
	c.SessionID = ""
	blocked, ran, out := run(t, AllowAll, Options{}, c)
	if !blocked || ran || out.Verdict.Reason != "no session identity" {
		t.Fatalf("blocked=%v ran=%v verdict=%+v", blocked, ran, out.Verdict)
	}
}

func TestBudgetVisibleToDecider(t *testing.T) {
	b := &fakeBudget{max: 10, used: map[string]int64{"s1": 3}}
	var seen BudgetState
	d := DeciderFunc(func(_ context.Context, c ToolCall) (Verdict, error) {
		seen = c.Budget
		return Verdict{Decision: Allow}, nil
	})
	_, _, out := run(t, d, Options{Budget: b}, testCall())
	if !seen.Enabled || seen.Calls != 3 || seen.MaxCalls != 10 {
		t.Errorf("decider saw %+v", seen)
	}
	if out.Call.Budget.Calls != 4 {
		t.Errorf("outcome budget after consume = %+v", out.Call.Budget)
	}
}

func TestBudgetExhaustedDenies(t *testing.T) {
	b := &fakeBudget{max: 2}
	for i := range 2 {
		if blocked, _, _ := run(t, AllowAll, Options{Budget: b}, testCall()); blocked {
			t.Fatalf("call %d blocked", i)
		}
	}
	blocked, ran, out := run(t, AllowAll, Options{Budget: b}, testCall())
	if !blocked || ran {
		t.Fatal("third call ran")
	}
	if out.Verdict.PolicyIDs[0] != PolicyBudget || !strings.Contains(out.Verdict.Reason, "2 of 2 calls") {
		t.Errorf("verdict = %+v", out.Verdict)
	}
	// Another session has its own budget.
	other := testCall()
	other.SessionID = "s2"
	if blocked, _, _ := run(t, AllowAll, Options{Budget: b}, other); blocked {
		t.Error("other session blocked")
	}
}

func TestDeniedCallsDoNotConsumeBudget(t *testing.T) {
	b := &fakeBudget{max: 5}
	deny := DeciderFunc(func(context.Context, ToolCall) (Verdict, error) { return Verdict{Decision: Deny}, nil })
	run(t, deny, Options{Budget: b}, testCall())
	if len(b.consumed) != 0 {
		t.Fatalf("denied call consumed budget: %v", b.consumed)
	}
}

func TestBudgetFailuresFailClosed(t *testing.T) {
	for name, b := range map[string]*fakeBudget{
		"peek":    {max: 5, peekErr: errors.New("redis down")},
		"consume": {max: 5, consErr: errors.New("redis down")},
	} {
		t.Run(name, func(t *testing.T) {
			blocked, ran, out := run(t, AllowAll, Options{Budget: b}, testCall())
			if !blocked || ran || !strings.Contains(out.Err, "redis down") {
				t.Fatalf("blocked=%v ran=%v out=%+v", blocked, ran, out)
			}
		})
	}
}

func TestApprovalOutcomes(t *testing.T) {
	tests := []struct {
		name      string
		approver  Approver
		timeout   time.Duration
		wantRun   bool
		wantInMsg string
	}{
		{"approved", approverFunc(func(context.Context, ApprovalRequest) (ApprovalResult, error) {
			return ApprovalResult{Approved: true, By: "cli:ana"}, nil
		}), 0, true, "approved by cli:ana"},
		{"rejected", approverFunc(func(context.Context, ApprovalRequest) (ApprovalResult, error) {
			return ApprovalResult{Approved: false, By: "slack:U1"}, nil
		}), 0, false, "denied by slack:U1"},
		{"timeout", approverFunc(func(ctx context.Context, _ ApprovalRequest) (ApprovalResult, error) {
			<-ctx.Done()
			return ApprovalResult{}, ctx.Err()
		}), 20 * time.Millisecond, false, "timed out"},
		{"approver error", approverFunc(func(context.Context, ApprovalRequest) (ApprovalResult, error) {
			return ApprovalResult{Approved: true}, errors.New("slack unreachable")
		}), 0, false, "approval failed"},
		{"approver panic", approverFunc(func(context.Context, ApprovalRequest) (ApprovalResult, error) {
			panic("boom")
		}), 0, false, "approval failed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, ran, out := run(t, needsApproval(), Options{Approver: tt.approver, ApprovalTimeout: tt.timeout}, testCall())
			if ran != tt.wantRun {
				t.Fatalf("ran = %v, want %v (verdict %+v)", ran, tt.wantRun, out.Verdict)
			}
			if !strings.Contains(out.Verdict.Reason, tt.wantInMsg) {
				t.Errorf("reason %q lacks %q", out.Verdict.Reason, tt.wantInMsg)
			}
			if out.Approval == nil {
				t.Fatal("approval not recorded in outcome")
			}
		})
	}
}

func TestApproverSeesRequest(t *testing.T) {
	var got ApprovalRequest
	a := approverFunc(func(_ context.Context, r ApprovalRequest) (ApprovalResult, error) {
		got = r
		return ApprovalResult{Approved: true, By: "x"}, nil
	})
	run(t, needsApproval(), Options{Approver: a}, testCall())
	if got.ID != "c1" || got.Call.Tool != "send_email" || got.Verdict.PolicyIDs[0] != "ask" {
		t.Errorf("request = %+v", got)
	}
}

func TestDecisionLatencyExcludesHumanWait(t *testing.T) {
	a := approverFunc(func(context.Context, ApprovalRequest) (ApprovalResult, error) {
		time.Sleep(50 * time.Millisecond)
		return ApprovalResult{Approved: true, By: "x"}, nil
	})
	_, _, out := run(t, needsApproval(), Options{Approver: a}, testCall())
	if out.Approval.Wait < 50*time.Millisecond || out.DecisionLatency >= 50*time.Millisecond {
		t.Errorf("wait=%v decision=%v", out.Approval.Wait, out.DecisionLatency)
	}
}

func TestApprovedCallStillRespectsBudget(t *testing.T) {
	b := &fakeBudget{max: 0}
	a := approverFunc(func(context.Context, ApprovalRequest) (ApprovalResult, error) {
		return ApprovalResult{Approved: true, By: "x"}, nil
	})
	blocked, ran, out := run(t, needsApproval(), Options{Approver: a, Budget: b}, testCall())
	if !blocked || ran || out.Verdict.PolicyIDs[0] != PolicyBudget {
		t.Fatalf("approved call over budget ran: %+v", out.Verdict)
	}
}
