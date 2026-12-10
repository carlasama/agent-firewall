package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/carlasama/agent-firewall/migrations"
)

// Store is the Postgres audit trail: a Writer for new records plus queries.
type Store struct {
	*Writer
	pool *pgxpool.Pool
}

// Open connects, applies pending migrations and starts the background writer.
func Open(ctx context.Context, dsn string, opts WriterOptions) (*Store, error) {
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, fmt.Errorf("audit: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("audit: connect: %w", err)
	}
	if err := Migrate(ctx, pool); err != nil {
		pool.Close()
		return nil, err
	}
	s := &Store{pool: pool}
	s.Writer = newWriter(pgInserter{pool}, opts)
	return s, nil
}

// OpenReadOnly connects without migrating or starting a writer, for queries.
func OpenReadOnly(ctx context.Context, dsn string) (*Store, error) {
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, fmt.Errorf("audit: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("audit: connect: %w", err)
	}
	return &Store{pool: pool}, nil
}

// Migrate applies the embedded migrations.
func Migrate(ctx context.Context, pool *pgxpool.Pool) error {
	db := stdlib.OpenDBFromPool(pool)
	defer db.Close()
	p, err := goose.NewProvider(goose.DialectPostgres, db, migrations.FS)
	if err != nil {
		return fmt.Errorf("audit: migrations: %w", err)
	}
	if _, err := p.Up(ctx); err != nil {
		return fmt.Errorf("audit: migrate: %w", err)
	}
	return nil
}

// Close flushes the writer (if any) and closes the pool.
func (s *Store) Close(ctx context.Context) error {
	var err error
	if s.Writer != nil {
		err = s.Writer.Close(ctx)
	}
	s.pool.Close()
	return err
}

var columns = []string{
	"call_id", "session_id", "upstream", "tool", "args", "decision", "policy_ids", "reason",
	"forwarded", "tool_error", "error", "decision_latency_us", "upstream_latency_us", "created_at",
	"approval_result", "approval_by", "approval_wait_us", "budget_calls", "budget_cost_micros",
	"taint", "withheld",
}

func row(r Record) []any {
	ids := r.PolicyIDs
	if ids == nil {
		ids = []string{}
	}
	return []any{
		r.CallID, r.SessionID, r.Upstream, r.Tool, string(r.Args), r.Decision, ids, r.Reason,
		r.Forwarded, r.ToolError, r.Error, r.DecisionLatency.Microseconds(), r.UpstreamLatency.Microseconds(), r.At,
		r.ApprovalResult, r.ApprovalBy, r.ApprovalWait.Microseconds(), r.BudgetCalls, r.BudgetCostMicros,
		nullJSON(r.Taint), r.Withheld,
	}
}

type pgInserter struct{ pool *pgxpool.Pool }

func (p pgInserter) insertBatch(ctx context.Context, recs []Record) error {
	rows := make([][]any, len(recs))
	for i, r := range recs {
		rows[i] = row(r)
	}
	_, err := p.pool.CopyFrom(ctx, pgx.Identifier{"decisions"}, columns, pgx.CopyFromRows(rows))
	return err
}

var insertSQL = "INSERT INTO decisions (" + strings.Join(columns, ", ") + ") VALUES (" + placeholders(len(columns)) + ")"

func placeholders(n int) string {
	p := make([]string, n)
	for i := range p {
		p[i] = fmt.Sprintf("$%d", i+1)
	}
	return strings.Join(p, ", ")
}

func (p pgInserter) insertOne(ctx context.Context, r Record) error {
	_, err := p.pool.Exec(ctx, insertSQL, row(r)...)
	return err
}

// Filter selects records. Zero fields do not filter.
type Filter struct {
	SessionID string
	Tool      string
	Decision  string
	PolicyID  string
	Since     time.Time
	Until     time.Time
	Limit     int  // default 100, max 10000
	Tainted   bool // only calls with at least one tainted argument
}

// build returns the SQL and arguments for f, newest first.
func (f Filter) build() (string, []any) {
	var where []string
	var args []any
	add := func(cond string, v any) {
		args = append(args, v)
		where = append(where, fmt.Sprintf(cond, len(args)))
	}
	if f.SessionID != "" {
		add("session_id = $%d", f.SessionID)
	}
	if f.Tool != "" {
		add("tool = $%d", f.Tool)
	}
	if f.Decision != "" {
		add("decision = $%d", f.Decision)
	}
	if f.PolicyID != "" {
		add("$%d = ANY(policy_ids)", f.PolicyID)
	}
	if f.Tainted {
		where = append(where, "taint ? 'fields'")
	}
	if !f.Since.IsZero() {
		add("created_at >= $%d", f.Since)
	}
	if !f.Until.IsZero() {
		add("created_at < $%d", f.Until)
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	limit = min(limit, 10_000)

	q := "SELECT " + strings.Join(columns, ", ") + " FROM decisions"
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	args = append(args, limit)
	q += fmt.Sprintf(" ORDER BY created_at DESC, id DESC LIMIT $%d", len(args))
	return q, args
}

// Query returns matching records, newest first.
func (s *Store) Query(ctx context.Context, f Filter) ([]Record, error) {
	q, args := f.build()
	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("audit query: %w", err)
	}
	defer rows.Close()
	var out []Record
	for rows.Next() {
		var r Record
		var args, taint []byte
		var decUS, upUS, apUS int64
		if err := rows.Scan(&r.CallID, &r.SessionID, &r.Upstream, &r.Tool, &args, &r.Decision, &r.PolicyIDs,
			&r.Reason, &r.Forwarded, &r.ToolError, &r.Error, &decUS, &upUS, &r.At,
			&r.ApprovalResult, &r.ApprovalBy, &apUS, &r.BudgetCalls, &r.BudgetCostMicros, &taint, &r.Withheld); err != nil {
			return nil, fmt.Errorf("audit query: %w", err)
		}
		r.Args = args
		r.Taint = taint
		r.DecisionLatency = time.Duration(decUS) * time.Microsecond
		r.UpstreamLatency = time.Duration(upUS) * time.Microsecond
		r.ApprovalWait = time.Duration(apUS) * time.Microsecond
		out = append(out, r)
	}
	return out, rows.Err()
}

// Ping checks the connection; used by the health endpoint.
func (s *Store) Ping(ctx context.Context) error {
	if s == nil || s.pool == nil {
		return errors.New("audit disabled")
	}
	return s.pool.Ping(ctx)
}

// nullJSON stores an absent value as SQL NULL.
func nullJSON(b json.RawMessage) any {
	if len(b) == 0 {
		return nil
	}
	return string(b)
}
