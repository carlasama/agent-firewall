package policy

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/carlasama/agent-firewall/internal/pipeline"
)

func engine(t testing.TB, doc string) *Engine {
	t.Helper()
	e, err := New(map[string][]byte{"test.cedar": []byte(doc)}, map[string][]string{
		"send_email": {"sensitive"},
		"read_email": {"untrusted_source"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func tc(tool, args string) pipeline.ToolCall {
	return pipeline.ToolCall{ID: "c", SessionID: "s1", Upstream: "fake", Tool: tool, Args: json.RawMessage(args)}
}

func decide(t testing.TB, e *Engine, call pipeline.ToolCall) pipeline.Verdict {
	t.Helper()
	v, err := e.Decide(context.Background(), call)
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}
	return v
}

func TestDefaultDeny(t *testing.T) {
	e := engine(t, `permit(principal, action == Action::"read_email", resource);`)
	if v := decide(t, e, tc("send_email", `{}`)); v.Decision != pipeline.Deny || v.Reason != "no policy permits this call" {
		t.Fatalf("verdict = %+v", v)
	}
}

func TestPolicyIDs(t *testing.T) {
	e := engine(t, `
@id("named") permit(principal, action == Action::"read_email", resource);
permit(principal, action == Action::"read_email", resource);
`)
	v := decide(t, e, tc("read_email", `{}`))
	if v.Decision != pipeline.Allow || len(v.PolicyIDs) != 2 {
		t.Fatalf("verdict = %+v", v)
	}
	got := strings.Join(v.PolicyIDs, ",")
	if !strings.Contains(got, "named") || !strings.Contains(got, "test.cedar#1") {
		t.Errorf("policy ids = %v", v.PolicyIDs)
	}
}

func TestForbidBeatsPermit(t *testing.T) {
	e := engine(t, `
permit(principal, action, resource);
@id("no-send") @reason("sending is off") forbid(principal, action == Action::"send_email", resource);
`)
	v := decide(t, e, tc("send_email", `{}`))
	if v.Decision != pipeline.Deny || v.Reason != "sending is off" || v.PolicyIDs[0] != "no-send" {
		t.Fatalf("verdict = %+v", v)
	}
}

func TestActionClassesAndResourceHierarchy(t *testing.T) {
	e := engine(t, `
permit(principal, action in Action::"class:untrusted_source", resource in Upstream::"fake");
`)
	if v := decide(t, e, tc("read_email", `{}`)); v.Decision != pipeline.Allow {
		t.Errorf("read_email (untrusted_source on fake) = %+v", v)
	}
	if v := decide(t, e, tc("send_email", `{}`)); v.Decision != pipeline.Deny {
		t.Errorf("send_email is not in the class: %+v", v)
	}
	other := tc("read_email", `{}`)
	other.Upstream = "other"
	if v := decide(t, e, other); v.Decision != pipeline.Deny {
		t.Errorf("read_email on another upstream = %+v", v)
	}
}

func TestPrincipalIsSession(t *testing.T) {
	e := engine(t, `permit(principal == Session::"s1", action, resource);`)
	if v := decide(t, e, tc("read_email", `{}`)); v.Decision != pipeline.Allow {
		t.Errorf("s1 = %+v", v)
	}
	c := tc("read_email", `{}`)
	c.SessionID = "s2"
	if v := decide(t, e, c); v.Decision != pipeline.Deny {
		t.Errorf("s2 = %+v", v)
	}
}

func TestContextArgsTypes(t *testing.T) {
	e := engine(t, `
permit(principal, action, resource) when {
  context.args.n == 3 &&
  context.args.ok &&
  context.args.tags.contains("x") &&
  context.args.nested.deep == "y" &&
  context.args.price.greaterThan(decimal("1.5")) &&
  context.tool == "read_email" &&
  context.upstream == "fake" &&
  !(context.args has gone)
};`)
	args := `{"n":3,"ok":true,"tags":["x","x","z"],"nested":{"deep":"y"},"price":2.25,"gone":null}`
	if v := decide(t, e, tc("read_email", args)); v.Decision != pipeline.Allow {
		t.Fatalf("verdict = %+v", v)
	}
}

// TestEvaluationErrorDenies is the reason this engine exists in its current
// form: Cedar skips a policy that errors. Here the forbid errors because `to`
// is a set, not a string, so plain Cedar would let the permit through.
func TestEvaluationErrorDenies(t *testing.T) {
	e := engine(t, `
permit(principal, action, resource);
@id("no-evil") forbid(principal, action == Action::"send_email", resource)
  when { context.args.to like "*@evil.com" };
`)
	v, err := e.Decide(context.Background(), tc("send_email", `{"to":["x@evil.com"]}`))
	if err == nil {
		t.Fatal("expected an evaluation error")
	}
	if v.Decision != pipeline.Deny || v.PolicyIDs[0] != "no-evil" {
		t.Fatalf("verdict = %+v", v)
	}
	// Through the pipeline the error is fail-closed and the upstream never runs.
	ran := false
	res, _ := pipeline.New(e, pipeline.Options{}).Handle(context.Background(), tc("send_email", `{"to":["x@evil.com"]}`),
		func(context.Context) (*mcpResult, error) { ran = true; return nil, nil })
	if ran || !res.IsError {
		t.Fatal("evaluation error let the call through")
	}
}

func TestApprovalAnnotation(t *testing.T) {
	e := engine(t, `
permit(principal, action, resource);
@id("ask") @approval("required") @reason("needs a human")
forbid(principal, action == Action::"send_email", resource);
@id("hard-no") forbid(principal, action == Action::"send_email", resource) when { context.args has bcc };
`)
	if v := decide(t, e, tc("send_email", `{}`)); v.Decision != pipeline.RequireApproval || v.Reason != "needs a human" {
		t.Errorf("only approval forbid matched: %+v", v)
	}
	// A plain forbid alongside an approval forbid is a hard deny.
	if v := decide(t, e, tc("send_email", `{"bcc":"x"}`)); v.Decision != pipeline.Deny {
		t.Errorf("mixed forbids: %+v", v)
	}
}

func TestBadArgsDeny(t *testing.T) {
	e := engine(t, `permit(principal, action, resource);`)
	for _, args := range []string{`[1,2]`, `"str"`, `{"a":1} {"b":2}`, `{bad json`} {
		if v := decide(t, e, tc("read_email", args)); v.Decision != pipeline.Deny {
			t.Errorf("args %s: %+v", args, v)
		}
	}
	for _, args := range []string{``, `null`, `{}`} {
		if v := decide(t, e, tc("read_email", args)); v.Decision != pipeline.Allow {
			t.Errorf("args %q: %+v", args, v)
		}
	}
}

func TestLoadErrors(t *testing.T) {
	tests := []struct{ name, doc, want string }{
		{"syntax", `permit(principal action, resource);`, "test.cedar"},
		{"duplicate id", `@id("a") permit(principal, action, resource); @id("a") forbid(principal, action, resource);`, "duplicate"},
		{"approval on permit", `@approval("required") permit(principal, action, resource);`, "only makes sense on forbid"},
		{"approval bad value", `@approval("maybe") forbid(principal, action, resource);`, "must be"},
		{"empty", `// nothing`, "no policies"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := New(map[string][]byte{"test.cedar": []byte(tt.doc)}, nil)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestLoadFileAndDir(t *testing.T) {
	dir := t.TempDir()
	write := func(name, doc string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("a.cedar", `permit(principal, action == Action::"read_email", resource);`)
	write("b.cedar", `permit(principal, action == Action::"send_email", resource);`)
	write("notes.txt", `this is not a policy`)

	e, err := Load(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if e.Len() != 2 {
		t.Errorf("Len = %d, want 2", e.Len())
	}
	if e, err = Load(filepath.Join(dir, "a.cedar"), nil); err != nil || e.Len() != 1 {
		t.Errorf("single file: len=%v err=%v", e, err)
	}
	if _, err := Load(t.TempDir(), nil); err == nil {
		t.Error("empty dir should fail")
	}
	if _, err := Load(filepath.Join(dir, "missing"), nil); err == nil {
		t.Error("missing path should fail")
	}
}

func TestBudgetInContext(t *testing.T) {
	e := engine(t, `
permit(principal, action, resource);
@id("slow-down") @reason("too many emails this session")
forbid(principal, action == Action::"send_email", resource)
  when { context has budget && context.budget.calls >= 3 };
`)
	c := tc("send_email", `{}`)
	if v := decide(t, e, c); v.Decision != pipeline.Allow {
		t.Fatalf("no budget in context: %+v", v)
	}
	c.Budget = pipeline.BudgetState{Enabled: true, Calls: 3, MaxCalls: 100}
	if v := decide(t, e, c); v.Decision != pipeline.Deny || v.PolicyIDs[0] != "slow-down" {
		t.Fatalf("budget not visible: %+v", v)
	}
}

func TestTaintInContext(t *testing.T) {
	e := engine(t, `
permit(principal, action, resource);
@id("tainted-path") @reason("path from untrusted content")
forbid(principal, action == Action::"delete_file", resource)
  when { context has taint && context.taint.fields has path && context.taint.fields.path.contains("path") };
@id("from-web") @reason("copied web text")
forbid(principal, action == Action::"send_email", resource)
  when { context has taint && context.taint.sources.contains("fake/fetch_url") && context.taint.text_overlap >= 50 };
`)
	c := tc("delete_file", `{"path":"/x/y"}`)
	if v := decide(t, e, c); v.Decision != pipeline.Allow {
		t.Fatalf("no taint: %+v", v)
	}
	c.Taint = pipeline.TaintState{Enabled: true, Exposed: true}
	if v := decide(t, e, c); v.Decision != pipeline.Allow {
		t.Fatalf("exposed but clean: %+v", v)
	}
	c.Taint.Fields = map[string][]string{"path": {"path"}}
	if v := decide(t, e, c); v.Decision != pipeline.Deny || v.PolicyIDs[0] != "tainted-path" {
		t.Fatalf("tainted path: %+v", v)
	}
	m := tc("send_email", `{}`)
	m.Taint = pipeline.TaintState{Enabled: true, Fields: map[string][]string{"body": {"text"}}, Sources: []string{"fake/fetch_url"}, TextOverlap: 80}
	if v := decide(t, e, m); v.Decision != pipeline.Deny || v.PolicyIDs[0] != "from-web" {
		t.Fatalf("copied web text: %+v", v)
	}
}
