package taint

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

// ErrSessionFull is returned by Add when a session has reached its
// fingerprint limit. The tracker then withholds the output (fail closed).
var ErrSessionFull = errors.New("taint: session fingerprint limit reached")

// Store keeps each session's fingerprints and the tool they came from.
type Store interface {
	// Add records fingerprints from source ("upstream/tool"). It marks the
	// session as exposed to untrusted output even when hashes is empty.
	Add(ctx context.Context, session, source string, hashes []uint64) error
	// Lookup returns, for each hash, the source that recorded it first ("" if
	// none), and whether the session was ever exposed.
	Lookup(ctx context.Context, session string, hashes []uint64) (sources []string, exposed bool, err error)
}

// Memory is an in-process Store. Its fingerprints are lost when the process
// stops; see ADR 0011.
type Memory struct {
	mu        sync.Mutex
	sessions  map[string]*memSession
	max       int
	ttl       time.Duration
	now       func() time.Time
	lastSweep time.Time
}

type memSession struct {
	hashes  map[uint64]uint16 // → index into sources
	sources []string
	seen    time.Time
}

// NewMemory keeps up to max fingerprints per session, for ttl after the
// session's last activity.
func NewMemory(max int, ttl time.Duration) *Memory {
	return &Memory{sessions: map[string]*memSession{}, max: max, ttl: ttl, now: time.Now}
}

func (m *Memory) sweep(now time.Time) {
	if now.Sub(m.lastSweep) < time.Minute {
		return
	}
	m.lastSweep = now
	for id, s := range m.sessions {
		if now.Sub(s.seen) > m.ttl {
			delete(m.sessions, id)
		}
	}
}

func (m *Memory) Add(_ context.Context, session, source string, hashes []uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	m.sweep(now)
	s := m.sessions[session]
	if s == nil || now.Sub(s.seen) > m.ttl {
		s = &memSession{hashes: map[uint64]uint16{}}
		m.sessions[session] = s
	}
	s.seen = now
	fresh := 0
	for _, h := range hashes {
		if _, ok := s.hashes[h]; !ok {
			fresh++
		}
	}
	if len(s.hashes)+fresh > m.max {
		return ErrSessionFull
	}
	idx := -1
	for i, src := range s.sources {
		if src == source {
			idx = i
		}
	}
	if idx < 0 {
		if len(s.sources) == 1<<16 {
			return ErrSessionFull
		}
		s.sources = append(s.sources, source)
		idx = len(s.sources) - 1
	}
	for _, h := range hashes {
		if _, ok := s.hashes[h]; !ok {
			s.hashes[h] = uint16(idx)
		}
	}
	return nil
}

func (m *Memory) Lookup(_ context.Context, session string, hashes []uint64) ([]string, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	s := m.sessions[session]
	if s == nil || now.Sub(s.seen) > m.ttl {
		return make([]string, len(hashes)), false, nil
	}
	s.seen = now
	out := make([]string, len(hashes))
	for i, h := range hashes {
		if idx, ok := s.hashes[h]; ok {
			out[i] = s.sources[idx]
		}
	}
	return out, true, nil
}

// Redis is a Store shared by every firewall replica that survives restarts
// (with Redis persistence on). One hash per session: field = 8-byte
// fingerprint, value = source. Create the client with redisx.Open or
// redisx.Configure so OpTimeout is enforced.
type Redis struct {
	client    *redis.Client
	max       int64
	ttl       time.Duration
	opTimeout time.Duration
}

// NewRedis keeps up to max fingerprints per session, for ttl after the
// session's last activity. Each operation is bounded by opTimeout.
func NewRedis(client *redis.Client, max int, ttl, opTimeout time.Duration) *Redis {
	return &Redis{client: client, max: int64(max), ttl: ttl, opTimeout: opTimeout}
}

// Close closes the client.
func (r *Redis) Close() error { return r.client.Close() }

// Ping checks the connection, for the health endpoint.
func (r *Redis) Ping(ctx context.Context) error { return r.client.Ping(ctx).Err() }

// exposedField marks a session that received untrusted output; it is one
// byte long, so it can never collide with an 8-byte fingerprint.
const exposedField = "x"

func redisKey(session string) string {
	sum := sha256.Sum256([]byte(session))
	return "agent-firewall:taint:" + hex.EncodeToString(sum[:16])
}

func field(h uint64) string {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], h)
	return string(b[:])
}

func (r *Redis) Add(ctx context.Context, session, source string, hashes []uint64) error {
	ctx, cancel := context.WithTimeout(ctx, r.opTimeout)
	defer cancel()
	key := redisKey(session)
	n, err := r.client.HLen(ctx, key).Result()
	if err != nil {
		return err
	}
	// Counts hashes the session may already have, so it errs towards full.
	// Concurrent adds to one session can pass this check together; the
	// limit protects memory, not a security property.
	if n > 0 {
		n-- // the exposed marker
	}
	if n+int64(len(hashes)) > r.max {
		return ErrSessionFull
	}
	_, err = r.client.TxPipelined(ctx, func(p redis.Pipeliner) error {
		p.HSetNX(ctx, key, exposedField, "1")
		const chunk = 512
		for i := 0; i < len(hashes); i += chunk {
			end := min(i+chunk, len(hashes))
			args := make([]any, 0, 2*(end-i))
			for _, h := range hashes[i:end] {
				args = append(args, field(h), source)
			}
			// HSET overwrites; the first source would be kept by HSETNX, but
			// one source per fingerprint is enough to explain a match.
			p.HSet(ctx, key, args...)
		}
		p.PExpire(ctx, key, r.ttl)
		return nil
	})
	if err != nil {
		return fmt.Errorf("taint add: %w", err)
	}
	return nil
}

func (r *Redis) Lookup(ctx context.Context, session string, hashes []uint64) ([]string, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, r.opTimeout)
	defer cancel()
	key := redisKey(session)
	fields := make([]string, len(hashes))
	for i, h := range hashes {
		fields[i] = field(h)
	}
	var get *redis.SliceCmd
	var touch *redis.BoolCmd
	_, err := r.client.Pipelined(ctx, func(p redis.Pipeliner) error {
		if len(fields) > 0 {
			get = p.HMGet(ctx, key, fields...)
		}
		touch = p.PExpire(ctx, key, r.ttl) // false when the key does not exist
		return nil
	})
	if err != nil {
		return nil, false, fmt.Errorf("taint lookup: %w", err)
	}
	out := make([]string, len(hashes))
	if get != nil {
		for i, v := range get.Val() {
			if s, ok := v.(string); ok {
				out[i] = s
			}
		}
	}
	return out, touch.Val(), nil
}
