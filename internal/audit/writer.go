package audit

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/carlasama/agent-firewall/internal/pipeline"
)

// inserter is the storage side of the Writer. Postgres implements it; tests
// use a fake.
type inserter interface {
	// insertBatch writes all records or none.
	insertBatch(ctx context.Context, recs []Record) error
	// insertOne writes a single record.
	insertOne(ctx context.Context, rec Record) error
}

// WriterOptions tunes batching.
type WriterOptions struct {
	Buffer        int           // records waiting to be written; default 4096
	BatchSize     int           // max records per insert; default 256
	FlushInterval time.Duration // max wait before writing a partial batch; default 200ms
	Log           *slog.Logger
}

// Writer is a pipeline.OutcomeSink that writes records in the background.
type Writer struct {
	store inserter
	opts  WriterOptions
	ch    chan Record

	written atomic.Int64
	dropped atomic.Int64

	mu     sync.RWMutex // guards closed against Record racing Close
	closed bool
	done   chan struct{}
}

func newWriter(store inserter, opts WriterOptions) *Writer {
	if opts.Buffer <= 0 {
		opts.Buffer = 4096
	}
	if opts.BatchSize <= 0 {
		opts.BatchSize = 256
	}
	if opts.FlushInterval <= 0 {
		opts.FlushInterval = 200 * time.Millisecond
	}
	if opts.Log == nil {
		opts.Log = slog.New(slog.DiscardHandler)
	}
	w := &Writer{store: store, opts: opts, ch: make(chan Record, opts.Buffer), done: make(chan struct{})}
	go w.run()
	return w
}

// Record implements pipeline.OutcomeSink. It never blocks: when the buffer is
// full, or the writer is closed, the record is dropped and counted.
func (w *Writer) Record(_ context.Context, o pipeline.Outcome) {
	w.mu.RLock()
	defer w.mu.RUnlock()
	if w.closed {
		w.drop(1, "audit writer closed")
		return
	}
	select {
	case w.ch <- FromOutcome(o):
	default:
		w.drop(1, "audit buffer full")
	}
}

// Written and Dropped report totals since start, for metrics and tests.
func (w *Writer) Written() int64 { return w.written.Load() }
func (w *Writer) Dropped() int64 { return w.dropped.Load() }

func (w *Writer) drop(n int, why string) {
	total := w.dropped.Add(int64(n))
	// Log the first loss and then every 100th, so an outage is visible
	// without flooding the log.
	if total == int64(n) || total/100 != (total-int64(n))/100 {
		w.opts.Log.Error("audit records dropped", "count", n, "total_dropped", total, "reason", why)
	}
}

func (w *Writer) run() {
	defer close(w.done)
	batch := make([]Record, 0, w.opts.BatchSize)
	tick := time.NewTicker(w.opts.FlushInterval)
	defer tick.Stop()
	for {
		select {
		case r, ok := <-w.ch:
			if !ok {
				w.flush(batch)
				return
			}
			batch = append(batch, r)
			if len(batch) >= w.opts.BatchSize {
				w.flush(batch)
				batch = batch[:0]
			}
		case <-tick.C:
			if len(batch) > 0 {
				w.flush(batch)
				batch = batch[:0]
			}
		}
	}
}

// flush writes a batch. If the batch insert fails, records are retried one by
// one so a single bad record cannot take the others down with it.
func (w *Writer) flush(batch []Record) {
	if len(batch) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err := w.store.insertBatch(ctx, batch)
	if err == nil {
		w.written.Add(int64(len(batch)))
		return
	}
	w.opts.Log.Warn("audit batch insert failed, retrying one by one", "records", len(batch), "error", err)
	for _, r := range batch {
		if err := w.store.insertOne(ctx, r); err != nil {
			w.opts.Log.Error("audit record rejected", "call_id", r.CallID, "error", err)
			w.drop(1, "insert failed")
			continue
		}
		w.written.Add(1)
	}
}

// Close stops accepting records, writes what is buffered and waits, up to
// ctx's deadline. Calls to Record after Close are dropped and counted.
func (w *Writer) Close(ctx context.Context) error {
	w.mu.Lock()
	if !w.closed {
		w.closed = true
		close(w.ch)
	}
	w.mu.Unlock()
	select {
	case <-w.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
