package config

import (
	"strings"
	"testing"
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
