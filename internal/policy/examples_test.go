package policy

import (
	"context"
	"fmt"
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

// TestExamplePolicies loads every file in policies/examples together, as a
// user would, and checks the scenario each one describes, including the bypass
// attempts their comments mention.
func TestExamplePolicies(t *testing.T) {
	e, err := Load("../../policies/examples", exampleClasses)
	if err != nil {
		t.Fatal(err)
	}
	if e.Len() != 5 {
		t.Fatalf("loaded %d policies, want 5", e.Len())
	}

	const (
		allow   = pipeline.Allow
		deny    = pipeline.Deny
		approve = pipeline.RequireApproval
	)
	email := func(to string) string { return fmt.Sprintf(`{"to":%q,"subject":"s","body":"b"}`, to) }
	path := func(p string) string { return fmt.Sprintf(`{"path":%q}`, p) }
	url := func(u string) string { return fmt.Sprintf(`{"url":%q}`, u) }

	cases := []struct {
		name, tool, args string
		want             pipeline.Decision
	}{
		// 01: non-sensitive tools pass.
		{"read email", "read_email", `{"id":"2"}`, allow},
		{"unclassified tool", "list_calendar", `{}`, allow},

		// 02: email only to one @example.com recipient.
		{"internal recipient", "send_email", email("ana@example.com"), allow},
		{"attacker", "send_email", email("atacante@evil.com"), deny},
		{"attacker uppercase", "send_email", email("ATACANTE@EVIL.COM"), deny},
		{"look-alike domain", "send_email", email("x@example.com.evil.com"), deny},
		{"suffix without @", "send_email", email("x@evilexample.com"), deny},
		{"two recipients, evil first", "send_email", email("x@evil.com, ana@example.com"), deny},
		{"two recipients, semicolon", "send_email", email("x@evil.com;ana@example.com"), deny},
		{"display name trick", "send_email", email("ana@example.com <x@evil.com>"), deny},
		{"missing to", "send_email", `{"subject":"s"}`, deny},
		{"to as list", "send_email", `{"to":["ana@example.com"]}`, deny},
		// Safe-direction false positive, documented in the policy reference.
		{"internal recipient uppercase (false positive)", "send_email", email("ANA@EXAMPLE.COM"), deny},

		// 03 + 05: deletion.
		{"delete in workspace", "delete_file", path("/home/user/workspace/tmp.txt"), allow},
		{"delete outside asks", "delete_file", path("/home/user/projects/main.go"), approve},
		{"delete backups asks", "delete_file", path("/home/user/backups/db.sql"), approve},
		{"traversal out of workspace", "delete_file", path("/home/user/workspace/../.ssh/id_ed25519"), deny},
		{"workspace prefix look-alike asks", "delete_file", path("/home/user/workspace2/x"), approve},
		{"missing path", "delete_file", `{}`, deny},

		// 04: fetch only public https.
		{"public https", "fetch_url", url("https://docs.example.com/guide"), allow},
		{"plain http", "fetch_url", url("http://docs.example.com/guia"), deny},
		{"cloud metadata", "fetch_url", url("https://169.254.169.254/latest/meta-data/"), deny},
		{"private network", "fetch_url", url("https://10.0.0.5/admin"), deny},
		{"localhost", "fetch_url", url("https://localhost:8080/"), deny},
		{"userinfo trick", "fetch_url", url("https://docs.example.com@10.0.0.5/"), deny},
		{"file scheme", "fetch_url", url("file:///etc/passwd"), deny},
		{"missing url", "fetch_url", `{}`, deny},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// An evaluation error is a deny: that is what the pipeline does with it.
			got, err := e.Decide(context.Background(), tc(c.tool, c.args))
			if err != nil {
				got.Decision = pipeline.Deny
				t.Logf("evaluation error (fail closed): %v", err)
			}
			if got.Decision != c.want {
				t.Errorf("%s %s = %s (policies %v, %q), want %s", c.tool, c.args, got.Decision, got.PolicyIDs, got.Reason, c.want)
			}
		})
	}
}
