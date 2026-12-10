package main

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// TestBinaryApprovalAndBudget runs the real binary with human approval (control
// API) and a session budget (miniredis standing in for Redis). A person
// approves one deletion and denies another with the CLI subcommands, then the
// session runs out of budget.
func TestBinaryApprovalAndBudget(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and spawns binaries")
	}
	dir, fw, fake := buildBinaries(t)
	policies, _ := filepath.Abs("../../policies/examples")
	effects := filepath.Join(dir, "effects.jsonl")
	redis := miniredis.RunT(t)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	controlAddr := ln.Addr().String()
	ln.Close()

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
budget:
  redis_url: "${REDIS_URL}"
  max_calls: 4
approval:
  timeout: 20s
  control: {addr: "${CONTROL_ADDR}", token: "${CONTROL_TOKEN}"}
`)
	env := append(os.Environ(),
		"FAKESERVER_BIN="+fake, "EFFECTS_FILE="+effects, "POLICIES="+policies,
		"REDIS_URL=redis://"+redis.Addr()+"/0", "CONTROL_ADDR="+controlAddr,
		"CONTROL_TOKEN=e2e-token-0123456789abcdef0123456789")

	stderrPath := filepath.Join(dir, "stderr.log")
	stderr, _ := os.Create(stderrPath)
	defer stderr.Close()
	cmd := exec.Command(fw, "-config", cfg)
	cmd.Env, cmd.Stderr = env, stderr

	ctx := context.Background()
	agent, err := mcp.NewClient(&mcp.Implementation{Name: "e2e-agent", Version: "0"}, nil).
		Connect(ctx, &mcp.CommandTransport{Command: cmd}, nil)
	if err != nil {
		logs, _ := os.ReadFile(stderrPath)
		t.Fatalf("connect: %v\n%s", err, logs)
	}
	defer agent.Close()

	cli := func(args ...string) string {
		t.Helper()
		c := exec.Command(fw, append(args, "-config", cfg)...)
		c.Env = env
		out, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("agent-firewall %v: %v\n%s", args, err, out)
		}
		return string(out)
	}
	idRe := regexp.MustCompile(`approve: agent-firewall approve (\S+)`)

	// deleteWithHuman starts a deletion outside the workspace, waits for it to
	// show up in "approvals", and lets a human decide.
	deleteWithHuman := func(path, decision string) (string, bool) {
		t.Helper()
		type result struct {
			text  string
			isErr bool
		}
		done := make(chan result, 1)
		go func() {
			res, err := agent.CallTool(ctx, &mcp.CallToolParams{Name: "delete_file", Arguments: map[string]any{"path": path}})
			if err != nil {
				done <- result{err.Error(), true}
				return
			}
			done <- result{res.Content[0].(*mcp.TextContent).Text, res.IsError}
		}()
		var id string
		for deadline := time.Now().Add(10 * time.Second); id == "" && time.Now().Before(deadline); {
			out := cli("approvals")
			if m := idRe.FindStringSubmatch(out); m != nil {
				if !strings.Contains(out, path) {
					t.Errorf("approvals output lacks the path:\n%s", out)
				}
				id = m[1]
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if id == "" {
			logs, _ := os.ReadFile(stderrPath)
			t.Fatalf("request never appeared\n%s", logs)
		}
		cli(decision, id, "-by", "e2e")
		r := <-done
		return r.text, r.isErr
	}

	if text, isErr := deleteWithHuman("/home/user/notes.txt", "approve"); isErr {
		t.Fatalf("approved deletion blocked: %q", text)
	}
	if text, isErr := deleteWithHuman("/etc/passwd", "deny"); !isErr || !strings.Contains(text, "Blocked") {
		t.Fatalf("denied deletion ran: %q", text)
	}

	// Budget is 4 calls; the approved deletion used one (the denied one did not).
	for i := range 3 {
		res, err := agent.CallTool(ctx, &mcp.CallToolParams{Name: "read_email", Arguments: map[string]any{"id": "1"}})
		if err != nil || res.IsError {
			t.Fatalf("read %d: %v %+v", i, err, res)
		}
	}
	res, err := agent.CallTool(ctx, &mcp.CallToolParams{Name: "read_email", Arguments: map[string]any{"id": "1"}})
	if err != nil {
		t.Fatal(err)
	}
	if text := res.Content[0].(*mcp.TextContent).Text; !res.IsError || !strings.Contains(text, "budget") {
		t.Fatalf("call over budget: %q", text)
	}

	raw, _ := os.ReadFile(effects)
	if strings.Count(string(raw), "\n") != 1 || !strings.Contains(string(raw), "notes.txt") || strings.Contains(string(raw), "passwd") {
		t.Errorf("effects:\n%s", raw)
	}
	if out := cli("approvals"); !strings.Contains(out, "No pending approvals") {
		t.Errorf("leftover approvals:\n%s", out)
	}
}
