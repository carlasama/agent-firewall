package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func noEnv(string) (string, bool) { return "", false }

func envOf(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
}

func TestParseDefaults(t *testing.T) {
	c, err := Parse([]byte(`
upstreams:
  - name: fake
    command: [fakeserver]
policies: {path: p}
`), noEnv)
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen.Mode != "stdio" || c.Listen.Path != "/mcp" || c.Log.Level != "info" || c.Log.Format != "json" {
		t.Errorf("defaults not applied: %+v", c)
	}
}

func TestParseExpandsEnv(t *testing.T) {
	c, err := Parse([]byte(`
upstreams:
  - name: remote
    url: https://tools.example/${PATH_PART}/mcp
policies: {path: p}
`), envOf(map[string]string{"PATH_PART": "v1"}))
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Upstreams[0].URL; got != "https://tools.example/v1/mcp" {
		t.Errorf("URL = %q", got)
	}
}

// Values are inserted after parsing, so backslashes, quotes and newlines in an
// environment variable stay inside one string.
func TestParseEnvValuesCannotAlterStructure(t *testing.T) {
	tests := map[string]string{
		"windows path":   `C:\Users\me\bin\fake.exe`,
		"quote":          `a" , "-evil`,
		"newline inject": "x\nlisten: {mode: http}",
	}
	for name, val := range tests {
		t.Run(name, func(t *testing.T) {
			c, err := Parse([]byte(`
upstreams:
  - name: fake
    command: ["${BIN}", "-v"]
policies: {path: p}
`), envOf(map[string]string{"BIN": val}))
			if err != nil {
				t.Fatal(err)
			}
			if got := c.Upstreams[0].Command; len(got) != 2 || got[0] != val {
				t.Errorf("command = %q, want [%q -v]", got, val)
			}
			if c.Listen.Mode != "stdio" {
				t.Errorf("env value changed listen.mode to %q", c.Listen.Mode)
			}
		})
	}
}

func TestParseEnvNotExpandedInKeys(t *testing.T) {
	_, err := Parse([]byte("upstreams: [{name: a, url: x}]\n${KEY}: 1\n"), envOf(map[string]string{"KEY": "listen"}))
	if err == nil {
		t.Fatal("a ${VAR} in a key must not be expanded into a known setting")
	}
}

func TestParseEmptyFile(t *testing.T) {
	if _, err := Parse(nil, noEnv); err == nil || !strings.Contains(err.Error(), "at least one upstream") {
		t.Fatalf("err = %v", err)
	}
}

func TestParseErrors(t *testing.T) {
	tests := []struct {
		name, yaml, want string
	}{
		{"unset env var", "upstreams: [{name: a, url: '${NOPE}'}]", "NOPE"},
		{"unknown key", "upstreams: [{name: a, url: x}]\nlisten: {mdoe: http}", "mdoe"},
		{"no upstreams", "listen: {mode: stdio}", "at least one upstream"},
		{"bad mode", "listen: {mode: grpc}\nupstreams: [{name: a, url: x}]", "listen.mode"},
		{"both command and url", "upstreams: [{name: a, url: x, command: [y]}]", "exactly one"},
		{"neither command nor url", "upstreams: [{name: a}]", "exactly one"},
		{"duplicate name", "upstreams: [{name: a, url: x}, {name: a, url: y}]", "duplicate"},
		{"env on url upstream", "upstreams: [{name: a, url: x, env: {K: v}}]", "env only applies"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse([]byte(tt.yaml), noEnv)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want it to mention %q", err, tt.want)
			}
		})
	}
}

func TestParseNewSections(t *testing.T) {
	c, err := Parse([]byte(`
upstreams: [{name: a, url: x}]
tools:
  untrusted_sources: [read_email, fetch_url]
  sensitive: [send_email, read_email]
policies: {path: policies/}
audit: {database_url: "${DB}"}
metrics: {addr: "127.0.0.1:9090"}
`), envOf(map[string]string{"DB": "postgres://u:p@h/db"}))
	if err != nil {
		t.Fatal(err)
	}
	if c.Audit.DatabaseURL != "postgres://u:p@h/db" || c.Audit.Buffer != 4096 || c.Metrics.Addr != "127.0.0.1:9090" {
		t.Errorf("audit/metrics = %+v %+v", c.Audit, c.Metrics)
	}
	cls := c.Tools.Classes()
	if got := cls["read_email"]; len(got) != 2 {
		t.Errorf("read_email classes = %v, want both", got)
	}
	if got := cls["send_email"]; len(got) != 1 || got[0] != "sensitive" {
		t.Errorf("send_email classes = %v", got)
	}
}

func TestParseNewSectionErrors(t *testing.T) {
	tests := []struct{ name, yaml, want string }{
		{"missing policies", "upstreams: [{name: a, url: x}]", "policies.path"},
		{"reserved prefix", "upstreams: [{name: a, url: x}]\npolicies: {path: p}\ntools: {sensitive: ['class:x']}", "reserved prefix"},
		{"negative buffer", "upstreams: [{name: a, url: x}]\npolicies: {path: p}\naudit: {buffer: -1}", "audit.buffer"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse([]byte(tt.yaml), noEnv)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestLoadResolvesPolicyPathAgainstConfigDir(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "fw.yaml")
	if err := os.WriteFile(path, []byte("upstreams: [{name: a, url: x}]\npolicies: {path: rules}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(dir, "rules"); c.Policies.Path != want {
		t.Errorf("policies.path = %q, want %q", c.Policies.Path, want)
	}
}

// The example files users copy must stay valid as the schema evolves.
func TestShippedConfigsParse(t *testing.T) {
	env := envOf(map[string]string{
		"AGENT_FIREWALL_DATABASE_URL":  "postgres://x",
		"AGENT_FIREWALL_REDIS_URL":     "redis://x",
		"AGENT_FIREWALL_CONTROL_TOKEN": strings.Repeat("t", 32),
	})
	for _, path := range []string{"../../firewall.example.yaml", "../../deploy/firewall.compose.yaml"} {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Parse(raw, env); err != nil {
			t.Errorf("%s: %v", path, err)
		}
	}
}

func TestParsePhase3Sections(t *testing.T) {
	c, err := Parse([]byte(`
upstreams: [{name: a, url: x}]
policies: {path: p}
budget:
  redis_url: redis://localhost:6379/0
  max_calls: 100
  max_cost_usd: 1.5
  window: 1h
  default_cost_usd: 0.001
  tool_costs_usd: {send_email: 0.01}
approval:
  timeout: 30s
  control: {addr: "127.0.0.1:9091", token: "0123456789abcdef0123456789abcdef"}
  slack: {bot_token: xoxb-1, channel: C1, signing_secret: s, approvers: [U1]}
`), noEnv)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Budget.Enabled() || c.Budget.Window != time.Hour || Micros(c.Budget.MaxCostUSD) != 1_500_000 || Micros(c.Budget.ToolCostsUSD["send_email"]) != 10_000 {
		t.Errorf("budget = %+v", c.Budget)
	}
	if !c.Approval.Enabled() || c.Approval.Timeout != 30*time.Second || !c.Approval.Slack.Enabled() {
		t.Errorf("approval = %+v", c.Approval)
	}
	if c.Session.Header != "X-Agent-Session" {
		t.Errorf("session header default = %q", c.Session.Header)
	}
}

func TestParsePhase3Errors(t *testing.T) {
	base := "upstreams: [{name: a, url: x}]\npolicies: {path: p}\n"
	tests := []struct{ name, yaml, want string }{
		{"budget without limits", "budget: {redis_url: redis://x}", "neither max_calls"},
		{"negative cost", "budget: {redis_url: redis://x, max_calls: 1, tool_costs_usd: {a: -1}}", "cannot be negative"},
		{"short token", "approval: {control: {addr: ':9091', token: short}}", "at least 32"},
		{"token without addr", "approval: {control: {token: '0123456789abcdef0123456789abcdef'}}", "control.addr is not"},
		{"partial slack", "approval: {control: {addr: ':1', token: '0123456789abcdef0123456789abcdef'}, slack: {bot_token: x}}", "together"},
		{"slack without control", "approval: {slack: {bot_token: x, channel: c, signing_secret: s, approvers: [u]}}", "needs approval.control.addr"},
		{"timeout too long", "approval: {timeout: 2h}", "between 0 and 1h"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse([]byte(base+tt.yaml), noEnv)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestParseTaint(t *testing.T) {
	base := "upstreams: [{name: a, url: x}]\npolicies: {path: p}\n"
	c, err := Parse([]byte(base), noEnv)
	if err != nil {
		t.Fatal(err)
	}
	if tt := c.Taint; tt.NGramSize != 5 || tt.MinNGramMatches != 3 || tt.TextOverlapPercent != 25 || tt.MaxPerSession != 200_000 || tt.TTL != 24*time.Hour || tt.RedisURL != "" {
		t.Errorf("defaults = %+v", tt)
	}
	c, err = Parse([]byte(base+"taint: {redis_url: redis://x, ngram_size: 4, text_overlap_percent: 40, ttl: 2h}"), noEnv)
	if err != nil || c.Taint.NGramSize != 4 || c.Taint.TextOverlapPercent != 40 || c.Taint.TTL != 2*time.Hour {
		t.Fatalf("%+v %v", c.Taint, err)
	}
	for _, bad := range []string{"taint: {ngram_size: 1}", "taint: {text_overlap_percent: 101}", "taint: {max_fingerprints_per_session: 10}", "taint: {ttl: 1s}"} {
		if _, err := Parse([]byte(base+bad), noEnv); err == nil || !strings.Contains(err.Error(), "taint") {
			t.Errorf("%s: err = %v", bad, err)
		}
	}
}
