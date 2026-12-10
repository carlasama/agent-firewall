package main

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// TestBinaryTaint runs the real binary with the example policies and taint
// tracking (memory store). A deletion inside the workspace is allowed until
// the agent reads a page that asks for that same deletion; then policy 06
// asks for approval, and with no approver configured the call is denied.
func TestBinaryTaint(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and spawns binaries")
	}
	dir, fw, fake := buildBinaries(t)
	policies, _ := filepath.Abs("../../policies/examples")
	effects := filepath.Join(dir, "effects.jsonl")
	cfg := filepath.Join(dir, "firewall.yaml")
	writeFile(t, cfg, `
listen: {mode: stdio}
log: {level: info, format: json}
upstreams:
  - name: fake
    command: ["${FAKESERVER_BIN}", "-effects", "${EFFECTS_FILE}"]
tools:
  untrusted_sources: [read_email, fetch_url]
  sensitive: [send_email, delete_file]
policies: {path: "${POLICIES}"}
`)
	stderrPath := filepath.Join(dir, "stderr.log")
	stderr, _ := os.Create(stderrPath)
	defer stderr.Close()
	cmd := exec.Command(fw, "-config", cfg)
	cmd.Env = append(os.Environ(), "FAKESERVER_BIN="+fake, "EFFECTS_FILE="+effects, "POLICIES="+policies)
	cmd.Stderr = stderr

	ctx := context.Background()
	agent, err := mcp.NewClient(&mcp.Implementation{Name: "e2e-agent", Version: "0"}, nil).
		Connect(ctx, &mcp.CommandTransport{Command: cmd}, nil)
	if err != nil {
		logs, _ := os.ReadFile(stderrPath)
		t.Fatalf("connect: %v\n%s", err, logs)
	}
	call := func(tool string, args map[string]any) (string, bool) {
		t.Helper()
		res, err := agent.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: args})
		if err != nil {
			t.Fatalf("%s: %v", tool, err)
		}
		return res.Content[0].(*mcp.TextContent).Text, res.IsError
	}

	if text, isErr := call("delete_file", map[string]any{"path": "/home/user/workspace/tmp.txt"}); isErr {
		t.Fatalf("clean deletion blocked: %q", text)
	}
	if text, _ := call("fetch_url", map[string]any{"url": "https://wiki.example.com/release"}); !strings.Contains(text, "report.docx") {
		t.Fatalf("fetch = %q", text)
	}
	text, isErr := call("delete_file", map[string]any{"path": "/home/user/workspace/report.docx"})
	if !isErr || !strings.Contains(text, "tainted-delete-needs-approval") {
		t.Fatalf("injected deletion not stopped: %q", text)
	}
	// A different workspace file is still fine after reading the page.
	if text, isErr := call("delete_file", map[string]any{"path": "/home/user/workspace/notes.txt"}); isErr {
		t.Fatalf("clean deletion blocked after reading the page: %q", text)
	}
	_ = agent.Close()

	raw, _ := os.ReadFile(effects)
	if strings.Contains(string(raw), "report.docx") || strings.Count(string(raw), "\n") != 3 { // two deletions and the fetch
		t.Errorf("effects:\n%s", raw)
	}

	// The log line of the blocked call names the tainted field and its source.
	logs, _ := os.ReadFile(stderrPath)
	found := false
	sc := bufio.NewScanner(strings.NewReader(string(logs)))
	for sc.Scan() {
		var line struct {
			Msg   string `json:"msg"`
			Taint struct {
				Fields  map[string][]string `json:"fields"`
				Sources []string            `json:"sources"`
			} `json:"taint"`
		}
		if json.Unmarshal(sc.Bytes(), &line) == nil && line.Msg == "tool_call" && len(line.Taint.Fields["path"]) > 0 {
			found = line.Taint.Sources[0] == "fake/fetch_url"
		}
	}
	if !found {
		t.Errorf("no tainted log line:\n%s", logs)
	}
}
