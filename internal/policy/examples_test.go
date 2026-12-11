package policy

import (
	"context"
	"encoding/json"
	"os"
	"reflect"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/carlasama/agent-firewall/internal/pipeline"
)

type mcpResult = mcp.CallToolResult

// exampleClasses mirrors firewall.example.yaml.
var exampleClasses = map[string][]string{
	"read_email":  {"untrusted_source"},
	"fetch_url":   {"untrusted_source"},
	"send_email":  {"sensitive"},
	"delete_file": {"sensitive"},
}

// exampleCases is testdata/example_cases.json. The site's policy playground
// runs the same file through Cedar compiled to WebAssembly
// (site/src/lib/cedar.test.ts), so the two engines cannot drift apart on these
// policies without a test failing.
type exampleCases struct {
	Classes map[string][]string `json:"classes"`
	Cases   []struct {
		Name  string              `json:"name"`
		Tool  string              `json:"tool"`
		Args  json.RawMessage     `json:"args"`
		Want  string              `json:"want"`  // allow | deny | approval
		Taint map[string][]string `json:"taint"` // null: taint tracking off
	} `json:"cases"`
}

// TestExamplePolicies loads every file in policies/examples together, as a
// user would, and checks the scenario each one describes, including the bypass
// attempts their comments mention.
func TestExamplePolicies(t *testing.T) {
	raw, err := os.ReadFile("testdata/example_cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var ec exampleCases
	if err := json.Unmarshal(raw, &ec); err != nil {
		t.Fatal(err)
	}
	if len(ec.Cases) != 37 {
		t.Fatalf("%d cases, want 37", len(ec.Cases))
	}
	if !reflect.DeepEqual(ec.Classes, exampleClasses) {
		t.Fatalf("classes in the fixture %v differ from firewall.example.yaml %v", ec.Classes, exampleClasses)
	}

	e, err := Load("../../policies/examples", ec.Classes)
	if err != nil {
		t.Fatal(err)
	}
	if e.Len() != 7 {
		t.Fatalf("loaded %d policies, want 7", e.Len())
	}

	want := map[string]pipeline.Decision{
		"allow":    pipeline.Allow,
		"deny":     pipeline.Deny,
		"approval": pipeline.RequireApproval,
	}
	for _, c := range ec.Cases {
		t.Run(c.Name, func(t *testing.T) {
			w, ok := want[c.Want]
			if !ok {
				t.Fatalf("unknown want %q", c.Want)
			}
			// An evaluation error is a deny: that is what the pipeline does with it.
			call := tc(c.Tool, string(c.Args))
			if c.Taint != nil {
				call.Taint = pipeline.TaintState{Enabled: true, Exposed: true, Fields: c.Taint}
			}
			got, err := e.Decide(context.Background(), call)
			if err != nil {
				got.Decision = pipeline.Deny
				t.Logf("evaluation error (fail closed): %v", err)
			}
			if got.Decision != w {
				t.Errorf("%s %s = %s (policies %v, %q), want %s", c.Tool, c.Args, got.Decision, got.PolicyIDs, got.Reason, w)
			}
		})
	}
}
