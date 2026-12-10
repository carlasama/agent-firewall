// Package policy decides tool calls with Cedar.
//
// Every call becomes one Cedar request:
//
//	principal  Session::"<session id>"
//	action     Action::"<tool>"            in Action::"class:<class>" for each class in the config
//	resource   Tool::"<upstream>/<tool>"   in Upstream::"<upstream>"
//	context    { tool: String, upstream: String, args: Record,
//	             budget?: { calls, max_calls, cost_micros, max_cost_micros: Long },
//	             taint?:  { tainted: Bool, exposed: Bool, sources: Set<String>,
//	                        fields: { <argument>: Set<String> }, text_overlap: Long } }
//
// taint.fields lists each top-level argument carrying content from untrusted
// output, with the kinds of match: "email", "url", "host", "path", "id",
// "text" (docs/adr/0011-taint-tracking.md).
//
// Cedar's own rules apply: no matching permit means deny, and any matching
// forbid beats every permit. On top of that, this package adds two rules
// (docs/adr/0006-policy-model.md):
//
//   - An error while evaluating any policy denies the call. Cedar skips a
//     policy that errors, so a forbid that fails on an unexpected argument
//     type would otherwise silently stop protecting.
//   - A deny produced only by forbid policies annotated @approval("required")
//     becomes RequireApproval.
package policy

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"

	cedar "github.com/cedar-policy/cedar-go"

	"github.com/carlasama/agent-firewall/internal/pipeline"
)

// Annotations the engine reads.
const (
	annID       = "id"       // @id("no-external-email"): stable policy name in logs, audit and blocked messages
	annReason   = "reason"   // @reason("..."): shown to the agent when this policy blocks
	annApproval = "approval" // @approval("required") on a forbid: ask a human instead of denying
)

// Entity types used in requests.
var (
	typeSession  = cedar.EntityType("Session")
	typeAction   = cedar.EntityType("Action")
	typeTool     = cedar.EntityType("Tool")
	typeUpstream = cedar.EntityType("Upstream")
)

// Engine is a pipeline.Decider backed by a Cedar policy set. It is safe for
// concurrent use.
type Engine struct {
	policies *cedar.PolicySet
	meta     map[cedar.PolicyID]policyMeta
	classes  map[string][]string // tool → classes

	entities sync.Map // "upstream/tool" → cedar.EntityMap, built once per tool
}

type policyMeta struct {
	reason   string
	approval bool
}

// Load reads one .cedar file, or every .cedar file directly inside a
// directory, in name order. classes maps a tool name to the classes it belongs
// to (see config.Tools.Classes).
func Load(path string, classes map[string][]string) (*Engine, error) {
	files, err := policyFiles(path)
	if err != nil {
		return nil, err
	}
	docs := make(map[string][]byte, len(files))
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		docs[filepath.Base(f)] = b
	}
	return New(docs, classes)
}

func policyFiles(path string) ([]string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("policies: %w", err)
	}
	if !info.IsDir() {
		return []string{path}, nil
	}
	files, err := filepath.Glob(filepath.Join(path, "*.cedar"))
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("policies: no .cedar files in %s", path)
	}
	sort.Strings(files)
	return files, nil
}

// New builds an engine from policy documents keyed by file name.
//
// A policy's ID is its @id annotation, or "<file>#<n>" without one. IDs must
// be unique across all files.
func New(docs map[string][]byte, classes map[string][]string) (*Engine, error) {
	e := &Engine{policies: cedar.NewPolicySet(), meta: map[cedar.PolicyID]policyMeta{}, classes: classes}
	names := make([]string, 0, len(docs))
	for n := range docs {
		names = append(names, n)
	}
	sort.Strings(names)

	var errs []error
	for _, name := range names {
		list, err := cedar.NewPolicyListFromBytes(name, docs[name])
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
			continue
		}
		for i, p := range list {
			ann := p.Annotations()
			id := cedar.PolicyID(fmt.Sprintf("%s#%d", name, i))
			if v, ok := ann[annID]; ok {
				id = cedar.PolicyID(v)
			}
			if !e.policies.Add(id, p) {
				errs = append(errs, fmt.Errorf("%s: duplicate policy id %q", name, id))
				continue
			}
			m := policyMeta{reason: string(ann[annReason])}
			if v, ok := ann[annApproval]; ok {
				if v != "required" {
					errs = append(errs, fmt.Errorf("%s: policy %q: @approval must be \"required\", got %q", name, id, v))
				}
				if p.Effect() != cedar.Forbid {
					errs = append(errs, fmt.Errorf("%s: policy %q: @approval only makes sense on forbid", name, id))
				}
				m.approval = true
			}
			e.meta[id] = m
		}
	}
	if len(e.meta) == 0 && len(errs) == 0 {
		errs = append(errs, errors.New("policies: no policies found"))
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return e, nil
}

// Len returns the number of loaded policies.
func (e *Engine) Len() int { return len(e.meta) }

// Decide implements pipeline.Decider.
func (e *Engine) Decide(_ context.Context, call pipeline.ToolCall) (pipeline.Verdict, error) {
	args, err := ArgsToRecord(call.Args)
	if err != nil {
		// Not an internal failure: the input is unusable. Deny with the reason.
		return pipeline.Verdict{Decision: pipeline.Deny, Reason: err.Error()}, nil
	}
	ctxMap := cedar.RecordMap{
		"tool":     cedar.String(call.Tool),
		"upstream": cedar.String(call.Upstream),
		"args":     args,
	}
	if b := call.Budget; b.Enabled {
		// Usage before this call. Limits of 0 mean unlimited.
		ctxMap["budget"] = cedar.NewRecord(cedar.RecordMap{
			"calls":           cedar.Long(b.Calls),
			"max_calls":       cedar.Long(b.MaxCalls),
			"cost_micros":     cedar.Long(b.CostMicros),
			"max_cost_micros": cedar.Long(b.MaxCostMicros),
		})
	}
	if t := call.Taint; t.Enabled {
		fields := cedar.RecordMap{}
		for name, kinds := range t.Fields {
			fields[cedar.String(name)] = stringSet(kinds)
		}
		ctxMap["taint"] = cedar.NewRecord(cedar.RecordMap{
			"tainted":      cedar.Boolean(t.Tainted()),
			"exposed":      cedar.Boolean(t.Exposed),
			"fields":       cedar.NewRecord(fields),
			"sources":      stringSet(t.Sources),
			"text_overlap": cedar.Long(t.TextOverlap),
		})
	}
	req := cedar.Request{
		Principal: cedar.NewEntityUID(typeSession, cedar.String(call.SessionID)),
		Action:    cedar.NewEntityUID(typeAction, cedar.String(call.Tool)),
		Resource:  cedar.NewEntityUID(typeTool, cedar.String(call.Upstream+"/"+call.Tool)),
		Context:   cedar.NewRecord(ctxMap),
	}
	decision, diag := cedar.Authorize(e.policies, e.entitiesFor(call.Upstream, call.Tool), req)

	if len(diag.Errors) > 0 {
		ids := make([]string, 0, len(diag.Errors))
		msgs := make([]string, 0, len(diag.Errors))
		for _, de := range diag.Errors {
			ids = append(ids, string(de.PolicyID))
			msgs = append(msgs, fmt.Sprintf("%s: %s", de.PolicyID, de.Message))
		}
		return pipeline.Verdict{Decision: pipeline.Deny, PolicyIDs: ids},
			fmt.Errorf("policy evaluation error: %s", strings.Join(msgs, "; "))
	}

	ids := make([]string, 0, len(diag.Reasons))
	var reasons []string
	allApproval := len(diag.Reasons) > 0
	for _, r := range diag.Reasons {
		ids = append(ids, string(r.PolicyID))
		m := e.meta[r.PolicyID]
		if m.reason != "" && !slices.Contains(reasons, m.reason) {
			reasons = append(reasons, m.reason)
		}
		allApproval = allApproval && m.approval
	}

	switch {
	case decision == cedar.Allow:
		return pipeline.Verdict{Decision: pipeline.Allow, PolicyIDs: ids, Reason: "permitted"}, nil
	case len(ids) == 0:
		return pipeline.Verdict{Decision: pipeline.Deny, Reason: "no policy permits this call"}, nil
	case allApproval:
		return pipeline.Verdict{Decision: pipeline.RequireApproval, PolicyIDs: ids, Reason: joinReasons(reasons, "needs human approval")}, nil
	default:
		return pipeline.Verdict{Decision: pipeline.Deny, PolicyIDs: ids, Reason: joinReasons(reasons, "forbidden by policy")}, nil
	}
}

func joinReasons(r []string, fallback string) string {
	if len(r) == 0 {
		return fallback
	}
	return strings.Join(r, "; ")
}

// entitiesFor returns the action and resource entities with their groups.
// They depend only on the tool, so each map is built once and shared; Cedar
// only reads it.
func (e *Engine) entitiesFor(upstream, tool string) cedar.EntityMap {
	key := upstream + "/" + tool
	if m, ok := e.entities.Load(key); ok {
		return m.(cedar.EntityMap)
	}
	action := cedar.NewEntityUID(typeAction, cedar.String(tool))
	groups := make([]cedar.EntityUID, 0, len(e.classes[tool]))
	for _, c := range e.classes[tool] {
		groups = append(groups, cedar.NewEntityUID(typeAction, cedar.String("class:"+c)))
	}
	up := cedar.NewEntityUID(typeUpstream, cedar.String(upstream))
	res := cedar.NewEntityUID(typeTool, cedar.String(key))
	m := cedar.EntityMap{
		action: {UID: action, Parents: cedar.NewEntityUIDSet(groups...)},
		res:    {UID: res, Parents: cedar.NewEntityUIDSet(up)},
		up:     {UID: up},
	}
	actual, _ := e.entities.LoadOrStore(key, m)
	return actual.(cedar.EntityMap)
}

func stringSet(ss []string) cedar.Set {
	vals := make([]cedar.Value, len(ss))
	for i, s := range ss {
		vals[i] = cedar.String(s)
	}
	return cedar.NewSet(vals...)
}
