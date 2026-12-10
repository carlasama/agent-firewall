// Package budget counts calls and estimated cost per session in Redis.
//
// Limits apply per session over a fixed window that starts with the session's
// first counted call. Only calls the firewall lets through are counted; a
// denied call costs nothing. See docs/adr/0009-session-budget.md.
package budget

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/carlasama/agent-firewall/internal/pipeline"
)

// Config holds the limits. Zero MaxCalls or MaxCostMicros means unlimited in
// that dimension; costs are in millionths of a US dollar.
type Config struct {
	MaxCalls          int64
	MaxCostMicros     int64
	Window            time.Duration
	DefaultCostMicros int64
	ToolCostMicros    map[string]int64
	// OpTimeout bounds each Redis operation; past it the call is denied.
	// Default 500ms.
	OpTimeout time.Duration
}

// CostOf returns the estimated cost of one call to tool.
func (c Config) CostOf(tool string) int64 {
	if v, ok := c.ToolCostMicros[tool]; ok {
		return v
	}
	return c.DefaultCostMicros
}

// Redis implements pipeline.Budget.
type Redis struct {
	client *redis.Client
	cfg    Config
}

// Open connects to url (redis://...) and checks the connection.
func Open(ctx context.Context, url string, cfg Config) (*Redis, error) {
	opt, err := redis.ParseURL(url)
	if err != nil {
		return nil, fmt.Errorf("budget: %w", err)
	}
	// No retries: Consume is not idempotent, and a retry after a read timeout
	// could count one call twice. A failure denies the call instead (fail
	// closed), and the agent may try again.
	opt.MaxRetries = -1
	// Without this the client ignores context deadlines and waits out its own
	// 5s socket timeouts, holding every call while Redis hangs.
	opt.ContextTimeoutEnabled = true
	if opt.DialTimeout == 0 || opt.DialTimeout > time.Second {
		opt.DialTimeout = time.Second
	}
	r := New(redis.NewClient(opt), cfg)
	if err := r.client.Ping(ctx).Err(); err != nil {
		_ = r.client.Close()
		return nil, fmt.Errorf("budget: connect: %w", err)
	}
	return r, nil
}

// New wraps an existing client. Give it ContextTimeoutEnabled and MaxRetries -1,
// as Open does, or OpTimeout is not enforced.
func New(client *redis.Client, cfg Config) *Redis {
	if cfg.Window <= 0 {
		cfg.Window = 24 * time.Hour
	}
	if cfg.OpTimeout <= 0 {
		cfg.OpTimeout = 500 * time.Millisecond
	}
	return &Redis{client: client, cfg: cfg}
}

// Close closes the client.
func (r *Redis) Close() error { return r.client.Close() }

// Ping checks the connection, for the health endpoint.
func (r *Redis) Ping(ctx context.Context) error { return r.client.Ping(ctx).Err() }

// key hashes the session id: ids come from clients, and a hash keeps keys
// bounded and free of separators.
func key(sessionID string) string {
	sum := sha256.Sum256([]byte(sessionID))
	return "agent-firewall:budget:" + hex.EncodeToString(sum[:16])
}

func (r *Redis) state(calls, cost int64) pipeline.BudgetState {
	return pipeline.BudgetState{
		Enabled: true, Calls: calls, CostMicros: cost,
		MaxCalls: r.cfg.MaxCalls, MaxCostMicros: r.cfg.MaxCostMicros,
	}
}

// Peek implements pipeline.Budget.
func (r *Redis) Peek(ctx context.Context, sessionID string) (pipeline.BudgetState, error) {
	ctx, cancel := context.WithTimeout(ctx, r.cfg.OpTimeout)
	defer cancel()
	vals, err := r.client.HMGet(ctx, key(sessionID), "calls", "cost").Result()
	if err != nil {
		return pipeline.BudgetState{}, err
	}
	return r.state(toInt(vals[0]), toInt(vals[1])), nil
}

func toInt(v any) int64 {
	s, ok := v.(string)
	if !ok {
		return 0
	}
	var n int64
	_, _ = fmt.Sscan(s, &n)
	return n
}

// consumeScript checks both limits and increments both counters in one atomic
// step, so concurrent calls cannot overshoot. The window's TTL is set when the
// key is created and never extended.
//
// KEYS[1] budget hash   ARGV: max_calls, max_cost, cost, window_ms (0 = unlimited)
// Returns {allowed (0|1), calls, cost}.
var consumeScript = redis.NewScript(`
local calls = tonumber(redis.call('HGET', KEYS[1], 'calls') or '0')
local cost  = tonumber(redis.call('HGET', KEYS[1], 'cost') or '0')
local max_calls, max_cost, add = tonumber(ARGV[1]), tonumber(ARGV[2]), tonumber(ARGV[3])
if (max_calls > 0 and calls + 1 > max_calls) or (max_cost > 0 and cost + add > max_cost) then
  return {0, calls, cost}
end
local fresh = redis.call('EXISTS', KEYS[1]) == 0
calls = redis.call('HINCRBY', KEYS[1], 'calls', 1)
cost  = redis.call('HINCRBY', KEYS[1], 'cost', add)
if fresh then
  redis.call('PEXPIRE', KEYS[1], ARGV[4])
end
return {1, calls, cost}
`)

// Consume implements pipeline.Budget.
func (r *Redis) Consume(ctx context.Context, sessionID, tool string) (pipeline.BudgetState, error) {
	ctx, cancel := context.WithTimeout(ctx, r.cfg.OpTimeout)
	defer cancel()
	res, err := consumeScript.Run(ctx, r.client, []string{key(sessionID)},
		r.cfg.MaxCalls, r.cfg.MaxCostMicros, r.cfg.CostOf(tool), r.cfg.Window.Milliseconds()).Int64Slice()
	if err != nil {
		return pipeline.BudgetState{}, err
	}
	if len(res) != 3 {
		return pipeline.BudgetState{}, errors.New("budget: unexpected script result")
	}
	st := r.state(res[1], res[2])
	if res[0] == 0 {
		return st, pipeline.ErrBudgetExceeded
	}
	return st, nil
}
