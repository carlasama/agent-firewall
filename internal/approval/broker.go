// Package approval asks humans to approve tool calls.
//
// The Broker is the pipeline's Approver. It keeps each request pending in
// memory, tells the configured notifiers (Slack) about it, and waits until a
// human resolves it through the control API (used by the CLI) or a Slack
// button, or until the pipeline's timeout ends the wait. See
// docs/adr/0010-human-approval.md.
package approval

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/carlasama/agent-firewall/internal/pipeline"
)

var (
	ErrNotFound  = errors.New("no pending approval with that id")
	ErrNoChannel = errors.New("no approval channel could be reached")
)

// Notifier tells humans about requests and, later, about how they ended.
type Notifier interface {
	Name() string
	Notify(ctx context.Context, req pipeline.ApprovalRequest) error
	Resolved(ctx context.Context, req pipeline.ApprovalRequest, res pipeline.ApprovalResult)
}

// Pending is a request waiting for a human.
type Pending struct {
	Request pipeline.ApprovalRequest
	Since   time.Time
}

type waiter struct {
	Pending
	seq  uint64                       // arrival order, to break ties between equal timestamps
	done chan pipeline.ApprovalResult // buffered, receives exactly one result
}

// Broker implements pipeline.Approver.
type Broker struct {
	mu        sync.Mutex
	pending   map[string]*waiter
	seq       uint64
	notifiers []Notifier
	// passive is true when humans can poll for requests (the control API is
	// on), so a request can be answered even if every notifier failed.
	passive bool
	log     *slog.Logger
}

// NewBroker builds a broker. passive says whether the control API is serving.
func NewBroker(log *slog.Logger, passive bool, notifiers ...Notifier) *Broker {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Broker{pending: map[string]*waiter{}, notifiers: notifiers, passive: passive, log: log}
}

// Approve implements pipeline.Approver. It blocks until the request is
// resolved or ctx ends, and returns ctx's error in the second case.
func (b *Broker) Approve(ctx context.Context, req pipeline.ApprovalRequest) (pipeline.ApprovalResult, error) {
	w := &waiter{Pending: Pending{Request: req, Since: time.Now()}, done: make(chan pipeline.ApprovalResult, 1)}
	b.mu.Lock()
	b.seq++
	w.seq = b.seq
	b.pending[req.ID] = w
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		delete(b.pending, req.ID)
		b.mu.Unlock()
	}()

	reached := b.passive
	for _, n := range b.notifiers {
		if err := n.Notify(ctx, req); err != nil {
			b.log.Error("approval notifier failed", "notifier", n.Name(), "call_id", req.ID, "error", err)
			continue
		}
		reached = true
	}
	if !reached {
		return pipeline.ApprovalResult{}, ErrNoChannel
	}
	b.log.Info("approval requested", "call_id", req.ID, "session", req.Call.SessionID, "tool", req.Call.Tool)

	var res pipeline.ApprovalResult
	var err error
	select {
	case res = <-w.done:
	case <-ctx.Done():
		// Whoever removes the request from the map decides: this timeout or a
		// concurrent Resolve. If Resolve won, its result is already on the way
		// and the human who clicked is not told something false.
		b.mu.Lock()
		_, stillPending := b.pending[req.ID]
		delete(b.pending, req.ID)
		b.mu.Unlock()
		if stillPending {
			res, err = pipeline.ApprovalResult{TimedOut: errors.Is(ctx.Err(), context.DeadlineExceeded)}, ctx.Err()
		} else {
			res = <-w.done
		}
	}
	// Tell the channels how it ended, even after the caller's context is done.
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	for _, n := range b.notifiers {
		n.Resolved(rctx, req, res)
	}
	return res, err
}

// Resolve answers a pending request. by identifies the human, e.g. "cli:ana".
func (b *Broker) Resolve(id string, approved bool, by string) error {
	b.mu.Lock()
	w, ok := b.pending[id]
	if ok {
		delete(b.pending, id)
	}
	b.mu.Unlock()
	if !ok {
		return ErrNotFound
	}
	w.done <- pipeline.ApprovalResult{Approved: approved, By: by}
	b.log.Info("approval resolved", "call_id", id, "approved", approved, "by", by)
	return nil
}

// Pending lists waiting requests, oldest first.
func (b *Broker) Pending() []Pending {
	b.mu.Lock()
	ws := make([]*waiter, 0, len(b.pending))
	for _, w := range b.pending {
		ws = append(ws, w)
	}
	b.mu.Unlock()
	// Arrival order: timestamps can tie (Windows clock steps are ~0.5ms).
	slices.SortFunc(ws, func(a, b *waiter) int { return cmp.Compare(a.seq, b.seq) })
	out := make([]Pending, len(ws))
	for i, w := range ws {
		out[i] = w.Pending
	}
	return out
}
