package budget

import (
	"context"
	"errors"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"

	"github.com/carlasama/agent-firewall/internal/pipeline"
	"github.com/carlasama/agent-firewall/internal/redisx"
)

// newBudget runs against a real Redis when AGENT_FIREWALL_TEST_REDIS_URL is
// set, otherwise against miniredis (an in-process Redis that also runs Lua).
func newBudget(t *testing.T, cfg Config) (*Redis, *miniredis.Miniredis) {
	t.Helper()
	if url := os.Getenv("AGENT_FIREWALL_TEST_REDIS_URL"); url != "" {
		r, err := Open(context.Background(), url, cfg)
		if err != nil {
			t.Fatal(err)
		}
		// Delete only this package's keys: other packages' tests share the
		// database and run in parallel.
		if err := deleteKeys(r.client, "agent-firewall:budget:*"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = r.Close() })
		return r, nil
	}
	mr := miniredis.RunT(t)
	r := New(redis.NewClient(&redis.Options{Addr: mr.Addr()}), cfg)
	t.Cleanup(func() { _ = r.Close() })
	return r, mr
}

func TestCallLimit(t *testing.T) {
	r, _ := newBudget(t, Config{MaxCalls: 3})
	ctx := context.Background()
	for i := 1; i <= 3; i++ {
		st, err := r.Consume(ctx, "s", "read_email")
		if err != nil || st.Calls != int64(i) {
			t.Fatalf("call %d: st=%+v err=%v", i, st, err)
		}
	}
	st, err := r.Consume(ctx, "s", "read_email")
	if !errors.Is(err, pipeline.ErrBudgetExceeded) || st.Calls != 3 {
		t.Fatalf("4th call: st=%+v err=%v", st, err)
	}
	// A refused call is not counted.
	if p, _ := r.Peek(ctx, "s"); p.Calls != 3 || !p.Enabled || p.MaxCalls != 3 {
		t.Errorf("peek = %+v", p)
	}
}

func TestCostLimitUsesPerToolCosts(t *testing.T) {
	r, _ := newBudget(t, Config{MaxCostMicros: 25_000, DefaultCostMicros: 1_000,
		ToolCostMicros: map[string]int64{"send_email": 10_000}})
	ctx := context.Background()
	for _, tool := range []string{"send_email", "send_email", "read_email"} {
		if _, err := r.Consume(ctx, "s", tool); err != nil {
			t.Fatalf("%s: %v", tool, err)
		}
	}
	// 21_000 used; another send_email (10_000) would exceed 25_000, a read (1_000) fits.
	if _, err := r.Consume(ctx, "s", "send_email"); !errors.Is(err, pipeline.ErrBudgetExceeded) {
		t.Fatalf("send_email over budget: err = %v", err)
	}
	st, err := r.Consume(ctx, "s", "read_email")
	if err != nil || st.CostMicros != 22_000 {
		t.Fatalf("read_email: st=%+v err=%v", st, err)
	}
}

func TestZeroMeansUnlimited(t *testing.T) {
	r, _ := newBudget(t, Config{DefaultCostMicros: 1_000_000})
	for range 50 {
		if _, err := r.Consume(context.Background(), "s", "x"); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSessionsAreIndependent(t *testing.T) {
	r, _ := newBudget(t, Config{MaxCalls: 1})
	ctx := context.Background()
	if _, err := r.Consume(ctx, "a", "x"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Consume(ctx, "b", "x"); err != nil {
		t.Fatalf("session b affected by a: %v", err)
	}
}

func TestWindowExpires(t *testing.T) {
	r, mr := newBudget(t, Config{MaxCalls: 1, Window: time.Hour})
	if mr == nil {
		t.Skip("needs miniredis to fast-forward time")
	}
	ctx := context.Background()
	_, _ = r.Consume(ctx, "s", "x")
	if _, err := r.Consume(ctx, "s", "x"); !errors.Is(err, pipeline.ErrBudgetExceeded) {
		t.Fatal("limit not applied")
	}
	mr.FastForward(59 * time.Minute)
	if _, err := r.Consume(ctx, "s", "x"); !errors.Is(err, pipeline.ErrBudgetExceeded) {
		t.Fatal("window ended early")
	}
	mr.FastForward(2 * time.Minute)
	if _, err := r.Consume(ctx, "s", "x"); err != nil {
		t.Fatalf("new window: %v", err)
	}
}

// TestConcurrentConsumeNeverOvershoots is the reason for the Lua script.
func TestConcurrentConsumeNeverOvershoots(t *testing.T) {
	r, _ := newBudget(t, Config{MaxCalls: 50})
	var ok atomic.Int64
	var wg sync.WaitGroup
	for range 200 {
		wg.Go(func() {
			if _, err := r.Consume(context.Background(), "s", "x"); err == nil {
				ok.Add(1)
			}
		})
	}
	wg.Wait()
	if ok.Load() != 50 {
		t.Fatalf("%d calls allowed, want exactly 50", ok.Load())
	}
}

func TestPeekEmpty(t *testing.T) {
	r, _ := newBudget(t, Config{MaxCalls: 5})
	st, err := r.Peek(context.Background(), "never-seen")
	if err != nil || st.Calls != 0 || st.CostMicros != 0 || !st.Enabled {
		t.Fatalf("st=%+v err=%v", st, err)
	}
}

func TestRedisDownIsAnError(t *testing.T) {
	mr := miniredis.RunT(t)
	r := New(redis.NewClient(&redis.Options{Addr: mr.Addr(), MaxRetries: -1}), Config{MaxCalls: 5})
	mr.Close()
	ctx := context.Background()
	if _, err := r.Peek(ctx, "s"); err == nil {
		t.Error("peek succeeded with Redis down")
	}
	if _, err := r.Consume(ctx, "s", "x"); err == nil || errors.Is(err, pipeline.ErrBudgetExceeded) {
		t.Errorf("consume err = %v, want an infrastructure error", err)
	}
}

func TestKeyIsBoundedAndOpaque(t *testing.T) {
	long := string(make([]byte, 10_000))
	if k := key(long); len(k) > 64 || key("a:b") == key("a:c") {
		t.Errorf("key = %q", k)
	}
}

// A Redis that accepts connections but never answers must not hold calls for
// long: each operation gives up after OpTimeout and the call is denied.
func TestUnresponsiveRedisFailsFast(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close() // hold the connection open, say nothing
		}
	}()
	r := New(redis.NewClient(redisx.Configure(&redis.Options{Addr: ln.Addr().String()})),
		Config{MaxCalls: 5, OpTimeout: 100 * time.Millisecond})
	defer r.Close()
	start := time.Now()
	if _, err := r.Peek(context.Background(), "s"); err == nil {
		t.Fatal("peek succeeded against a silent server")
	}
	if _, err := r.Consume(context.Background(), "s", "x"); err == nil {
		t.Fatal("consume succeeded against a silent server")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("took %v", d)
	}
}

func deleteKeys(c *redis.Client, pattern string) error {
	ctx := context.Background()
	iter := c.Scan(ctx, 0, pattern, 1000).Iterator()
	for iter.Next(ctx) {
		if err := c.Del(ctx, iter.Val()).Err(); err != nil {
			return err
		}
	}
	return iter.Err()
}
