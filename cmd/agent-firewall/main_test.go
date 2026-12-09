package main

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// TestBinaryEndToEnd builds both binaries and runs them the way a user would:
// an MCP client spawns agent-firewall over stdio, which spawns fakeserver over
// stdio from its config file. It checks that calls pass through, that write
// tools really run, and that stdout stays clean while logs go to stderr.
func TestBinaryEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and spawns binaries")
	}
	dir := t.TempDir()
	exe := func(name string) string {
		if runtime.GOOS == "windows" {
			return filepath.Join(dir, name+".exe")
		}
		return filepath.Join(dir, name)
	}
	fw, fake := exe("agent-firewall"), exe("fakeserver")
	for bin, pkg := range map[string]string{fw: ".", fake: "../fakeserver"} {
		if out, err := exec.Command("go", "build", "-o", bin, pkg).CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v\n%s", pkg, err, out)
		}
	}

	effects := filepath.Join(dir, "effects.jsonl")
	cfg := filepath.Join(dir, "firewall.yaml")
	// The fakeserver path goes through an env var to exercise ${VAR} expansion.
	writeFile(t, cfg, `
listen: {mode: stdio}
log: {level: info, format: json}
upstreams:
  - name: fake
    command: ["${FAKESERVER_BIN}", "-effects", "${EFFECTS_FILE}"]
`)

	stderrPath := filepath.Join(dir, "stderr.log")
	stderr, err := os.Create(stderrPath)
	if err != nil {
		t.Fatal(err)
	}
	defer stderr.Close()

	cmd := exec.Command(fw, "-config", cfg)
	cmd.Env = append(os.Environ(), "FAKESERVER_BIN="+fake, "EFFECTS_FILE="+effects)
	cmd.Stderr = stderr

	ctx := context.Background()
	agent, err := mcp.NewClient(&mcp.Implementation{Name: "e2e-agent", Version: "0"}, nil).
		Connect(ctx, &mcp.CommandTransport{Command: cmd}, nil)
	if err != nil {
		logs, _ := os.ReadFile(stderrPath)
		t.Fatalf("connect to firewall: %v\nstderr:\n%s", err, logs)
	}

	res, err := agent.CallTool(ctx, &mcp.CallToolParams{Name: "read_email", Arguments: map[string]any{"id": "1"}})
	if err != nil {
		t.Fatal(err)
	}
	if text := res.Content[0].(*mcp.TextContent).Text; !strings.Contains(text, "ana@example.com") {
		t.Fatalf("read_email = %q", text)
	}
	if _, err := agent.CallTool(ctx, &mcp.CallToolParams{Name: "send_email",
		Arguments: map[string]any{"to": "ana@example.com", "subject": "s", "body": "b"}}); err != nil {
		t.Fatal(err)
	}
	if err := agent.Close(); err != nil {
		t.Logf("close: %v", err)
	}

	raw, err := os.ReadFile(effects)
	if err != nil {
		t.Fatalf("effects file: %v", err)
	}
	if n := strings.Count(string(raw), "\n"); n != 1 {
		t.Errorf("effects lines = %d, want 1:\n%s", n, raw)
	}

	// Every stderr line is JSON; the two tool calls are among them.
	logs, _ := os.ReadFile(stderrPath)
	calls := 0
	sc := bufio.NewScanner(strings.NewReader(string(logs)))
	for sc.Scan() {
		var line map[string]any
		if err := json.Unmarshal(sc.Bytes(), &line); err != nil {
			continue // fakeserver may write plain text to the shared stderr
		}
		if line["msg"] == "tool_call" {
			calls++
			if line["decision"] != "allow" || line["forwarded"] != true {
				t.Errorf("unexpected log line: %s", sc.Text())
			}
		}
	}
	if calls != 2 {
		t.Errorf("tool_call log lines = %d, want 2\n%s", calls, logs)
	}
}

func writeFile(t *testing.T, path, data string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}
