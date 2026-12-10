// Package audit keeps the decision trail in Postgres.
//
// Writing is asynchronous and batched so the audit never sits on the decision
// path (docs/adr/0007-async-audit.md). The cost is that a record can
// be lost if the buffer overflows or the database rejects it; every loss is
// counted and logged.
package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"

	"github.com/carlasama/agent-firewall/internal/pipeline"
)

// MaxArgsBytes caps the arguments stored per record. Larger arguments are
// replaced by their size and hash, so a huge payload cannot bloat the table.
const MaxArgsBytes = 64 << 10

// Record is one row of the decisions table.
type Record struct {
	CallID          string          `json:"call_id"`
	SessionID       string          `json:"session_id"`
	Upstream        string          `json:"upstream"`
	Tool            string          `json:"tool"`
	Args            json.RawMessage `json:"args"`
	Decision        string          `json:"decision"`
	PolicyIDs       []string        `json:"policy_ids"`
	Reason          string          `json:"reason"`
	Forwarded       bool            `json:"forwarded"`
	ToolError       bool            `json:"tool_error"`
	Error           string          `json:"error,omitempty"`
	DecisionLatency time.Duration   `json:"decision_latency"`
	UpstreamLatency time.Duration   `json:"upstream_latency"`
	At              time.Time       `json:"at"`

	ApprovalResult   string        `json:"approval_result,omitempty"` // approved | denied | timed_out | failed
	ApprovalBy       string        `json:"approval_by,omitempty"`
	ApprovalWait     time.Duration `json:"approval_wait,omitempty"`
	BudgetCalls      int64         `json:"budget_calls,omitempty"`
	BudgetCostMicros int64         `json:"budget_cost_micros,omitempty"`
	// Taint is the taint check result as JSON (nil when taint tracking is off).
	Taint    json.RawMessage `json:"taint,omitempty"`
	Withheld bool            `json:"withheld,omitempty"`
}

// FromOutcome builds a storable record. Everything an attacker can influence
// (arguments, ids, messages) is sanitised so Postgres accepts it: a record that
// the database rejects would be a way to act without leaving a trace.
func FromOutcome(o pipeline.Outcome) Record {
	ids := make([]string, len(o.Verdict.PolicyIDs))
	for i, id := range o.Verdict.PolicyIDs {
		ids[i] = cleanText(id)
	}
	at := o.Call.At
	if at.IsZero() {
		at = time.Now().UTC()
	}
	r := Record{
		CallID:          cleanText(o.Call.ID),
		SessionID:       cleanText(o.Call.SessionID),
		Upstream:        cleanText(o.Call.Upstream),
		Tool:            cleanText(o.Call.Tool),
		Args:            storableArgs(o.Call.Args),
		Decision:        string(o.Verdict.Decision),
		PolicyIDs:       ids,
		Reason:          cleanText(o.Verdict.Reason),
		Forwarded:       o.Forwarded,
		ToolError:       o.ToolError,
		Error:           cleanText(o.Err),
		DecisionLatency: o.DecisionLatency,
		UpstreamLatency: o.UpstreamLatency,
		At:              at,
	}
	if o.Call.Taint.Enabled {
		if b, err := json.Marshal(o.Call.Taint); err == nil {
			r.Taint = storableArgs(b) // field names come from the arguments
		}
	}
	r.Withheld = o.Withheld
	if o.Call.Budget.Enabled {
		r.BudgetCalls, r.BudgetCostMicros = o.Call.Budget.Calls, o.Call.Budget.CostMicros
	}
	if a := o.Approval; a != nil {
		r.ApprovalBy = cleanText(a.Result.By)
		r.ApprovalWait = a.Wait
		switch {
		case a.Result.TimedOut:
			r.ApprovalResult = "timed_out"
		case a.Result.Approved:
			r.ApprovalResult = "approved"
		case a.Result.By != "":
			r.ApprovalResult = "denied"
		default:
			r.ApprovalResult = "failed"
		}
	}
	return r
}

// cleanText removes NUL bytes (rejected by Postgres text) and invalid UTF-8.
func cleanText(s string) string {
	return strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", ""), "�")
}

// storableArgs returns JSON that Postgres jsonb accepts.
func storableArgs(raw json.RawMessage) json.RawMessage {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return json.RawMessage(`{}`)
	}
	if len(trimmed) > MaxArgsBytes {
		sum := sha256.Sum256(trimmed)
		b, _ := json.Marshal(map[string]any{
			"_truncated": true,
			"bytes":      len(trimmed),
			"sha256":     hex.EncodeToString(sum[:]),
		})
		return b
	}
	if !json.Valid(trimmed) {
		b, _ := json.Marshal(map[string]any{"_invalid_json": cleanText(string(trimmed))})
		return b
	}
	// jsonb rejects the escaped NUL character inside strings.
	if bytes.Contains(trimmed, []byte(`\u0000`)) {
		trimmed = bytes.ReplaceAll(trimmed, []byte(`\u0000`), []byte(`�`))
	}
	return trimmed
}
