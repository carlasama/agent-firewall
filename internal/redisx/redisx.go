// Package redisx opens Redis clients with the settings the firewall's
// fail-closed checks rely on.
package redisx

import (
	"context"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
)

// Open parses url, applies Configure and checks the connection.
func Open(ctx context.Context, url string) (*redis.Client, error) {
	opt, err := redis.ParseURL(url)
	if err != nil {
		return nil, err
	}
	c := redis.NewClient(Configure(opt))
	if err := c.Ping(ctx).Err(); err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("connect: %w", err)
	}
	return c, nil
}

// Configure sets:
//
//   - no retries: the firewall's writes (budget consume, taint record) are not
//     idempotent, and a retry after a read timeout could apply one twice. A
//     failure denies the call instead;
//   - context deadlines honoured: without ContextTimeoutEnabled the client
//     ignores them and waits out its own 5s socket timeouts, holding every
//     call while Redis hangs;
//   - a dial timeout of at most 1s.
func Configure(opt *redis.Options) *redis.Options {
	opt.MaxRetries = -1
	opt.ContextTimeoutEnabled = true
	if opt.DialTimeout == 0 || opt.DialTimeout > time.Second {
		opt.DialTimeout = time.Second
	}
	return opt
}
