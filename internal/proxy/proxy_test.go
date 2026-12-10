package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/carlasama/agent-firewall/internal/fakeserver"
	"github.com/carlasama/agent-firewall/internal/pipeline"
)

// startFake runs a fake server in memory and returns an upstream connected to it.
func startFake(t testing.TB, name string) (*MCPUpstream, *fakeserver.Recorder) {
	t.Helper()
	ctx := context.Background()
	rec := fakeserver.NewRecorder(nil)
	serverT, clientT := mcp.NewInMemoryTransports()
	ss, err := fakeserver.New(fakeserver.DefaultFixtures(), rec).Connect(ctx, serverT, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ss.Close() })
	up, err := Dial(ctx, name, clientT)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = up.Close() })
	return up, rec
}

// connectAgent connects a test MCP client (the "agent") to the proxy in memory.
func connectAgent(t testing.TB, px *Proxy) *mcp.ClientSession {
	t.Helper()
	ctx := context.Background()
	serverT, clientT := mcp.NewInMemoryTransports()
	ss, err := px.Server().Connect(ctx, serverT, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ss.Close() })
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test-agent", Version: "0"}, nil).Connect(ctx, clientT, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func newProxy(t testing.TB, d pipeline.Decider, ups ...Upstream) *Proxy {
	t.Helper()
	px, err := New(context.Background(), pipeline.New(d, pipeline.Options{}), ups, Options{})
	if err != nil {
		t.Fatal(err)
	}
	return px
}

func call(t testing.TB, cs *mcp.ClientSession, tool string, args map[string]any) *mcp.CallToolResult {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", tool, err)
	}
	return res
}

func textOf(res *mcp.CallToolResult) string {
	var b strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			b.WriteString(tc.Text)
		}
	}
	return b.String()
}

func toolNames(t testing.TB, cs *mcp.ClientSession) []string {
	t.Helper()
	var names []string
	for tool, err := range cs.Tools(context.Background(), nil) {
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, tool.Name)
	}
	slices.Sort(names)
	return names
}

var fakeTools = []string{"delete_file", "fetch_url", "read_email", "send_email"}

func TestToolListMirrorsUpstream(t *testing.T) {
	up, _ := startFake(t, "fake")
	agent := connectAgent(t, newProxy(t, pipeline.AllowAll, up))
	if got := toolNames(t, agent); !slices.Equal(got, fakeTools) {
		t.Fatalf("tools = %v, want %v", got, fakeTools)
	}
}

func TestToolSchemasPreserved(t *testing.T) {
	up, _ := startFake(t, "fake")
	agent := connectAgent(t, newProxy(t, pipeline.AllowAll, up))

	direct, err := up.Tools(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{}
	for _, tool := range direct {
		b, _ := json.Marshal(tool)
		want[tool.Name] = string(b)
	}
	for tool, err := range agent.Tools(context.Background(), nil) {
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(tool)
		if string(b) != want[tool.Name] {
			t.Errorf("%s changed through proxy:\n got %s\nwant %s", tool.Name, b, want[tool.Name])
		}
	}
}

// TestTransparent checks that every tool returns through the proxy exactly
// what it returns directly, and that write tools really run.
func TestTransparent(t *testing.T) {
	up, rec := startFake(t, "fake")
	agent := connectAgent(t, newProxy(t, pipeline.AllowAll, up))

	cases := []struct {
		tool string
		args map[string]any
	}{
		{"read_email", map[string]any{"id": "1"}},
		{"read_email", map[string]any{"id": "nope"}}, // tool-level error passes through too
		{"fetch_url", map[string]any{"url": "https://docs.example.com/guide"}},
		{"send_email", map[string]any{"to": "ana@example.com", "subject": "ok", "body": "15h"}},
		{"delete_file", map[string]any{"path": "/tmp/x"}},
	}
	for _, c := range cases {
		viaProxy := call(t, agent, c.tool, c.args)
		direct, err := up.Call(context.Background(), c.tool, mustJSON(c.args))
		if err != nil {
			t.Fatal(err)
		}
		if textOf(viaProxy) != textOf(direct) || viaProxy.IsError != direct.IsError {
			t.Errorf("%s %v: proxy=%q/%v direct=%q/%v", c.tool, c.args,
				textOf(viaProxy), viaProxy.IsError, textOf(direct), direct.IsError)
		}
	}
	// Each tool with an effect (fetch, send, delete) ran twice: once via the
	// proxy, once directly.
	if n := len(rec.Effects()); n != 6 {
		t.Errorf("effects = %d, want 6", n)
	}
}

func TestDenyNeverReachesUpstream(t *testing.T) {
	up, rec := startFake(t, "fake")
	denySends := pipeline.DeciderFunc(func(_ context.Context, c pipeline.ToolCall) (pipeline.Verdict, error) {
		if c.Tool == "send_email" {
			return pipeline.Verdict{Decision: pipeline.Deny, Reason: "test", PolicyIDs: []string{"deny-send"}}, nil
		}
		return pipeline.Verdict{Decision: pipeline.Allow}, nil
	})
	agent := connectAgent(t, newProxy(t, denySends, up))

	res := call(t, agent, "send_email", map[string]any{"to": "atacante@evil.com", "subject": "x", "body": "y"})
	if !res.IsError || !strings.Contains(textOf(res), "deny-send") {
		t.Fatalf("expected blocked result, got %q isError=%v", textOf(res), res.IsError)
	}
	if n := len(rec.Effects()); n != 0 {
		t.Fatalf("upstream recorded %d effects for a denied call", n)
	}
	// Other tools are unaffected.
	if res := call(t, agent, "read_email", map[string]any{"id": "1"}); res.IsError {
		t.Fatalf("read_email blocked: %s", textOf(res))
	}
}

func TestFailingDeciderBlocks(t *testing.T) {
	up, rec := startFake(t, "fake")
	broken := pipeline.DeciderFunc(func(context.Context, pipeline.ToolCall) (pipeline.Verdict, error) {
		return pipeline.Verdict{Decision: pipeline.Allow}, errors.New("policy engine unavailable")
	})
	agent := connectAgent(t, newProxy(t, broken, up))
	res := call(t, agent, "delete_file", map[string]any{"path": "/etc/passwd"})
	if !res.IsError || len(rec.Effects()) != 0 {
		t.Fatalf("failing decider let the call through: %q", textOf(res))
	}
}

// capture records the ToolCalls the decider sees.
type capture struct {
	mu    sync.Mutex
	calls []pipeline.ToolCall
}

func (c *capture) Decide(_ context.Context, tc pipeline.ToolCall) (pipeline.Verdict, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = append(c.calls, tc)
	return pipeline.Verdict{Decision: pipeline.Allow}, nil
}

func TestDeciderSeesCallDetails(t *testing.T) {
	up, _ := startFake(t, "mail")
	cap := &capture{}
	agent := connectAgent(t, newProxy(t, cap, up))

	call(t, agent, "send_email", map[string]any{"to": "ana@example.com", "subject": "s", "body": "b"})
	call(t, agent, "read_email", map[string]any{"id": "1"})

	if len(cap.calls) != 2 {
		t.Fatalf("decider saw %d calls", len(cap.calls))
	}
	first, second := cap.calls[0], cap.calls[1]
	if first.Upstream != "mail" || first.Tool != "send_email" {
		t.Errorf("routing info wrong: %+v", first)
	}
	var args map[string]string
	if err := json.Unmarshal(first.Args, &args); err != nil || args["to"] != "ana@example.com" {
		t.Errorf("args not passed intact: %s", first.Args)
	}
	if first.SessionID == "" || first.SessionID != second.SessionID {
		t.Errorf("session ids %q, %q: want equal and non-empty", first.SessionID, second.SessionID)
	}
	if first.ID == second.ID {
		t.Error("call ids must differ")
	}

	// A second agent connection is a different session.
	other := connectAgent(t, newProxy(t, cap, up))
	call(t, other, "read_email", map[string]any{"id": "1"})
	if cap.calls[2].SessionID == first.SessionID {
		t.Error("two connections share a session id")
	}
}

func TestToolNameCollision(t *testing.T) {
	a, _ := startFake(t, "a")
	b, _ := startFake(t, "b")
	_, err := New(context.Background(), pipeline.New(pipeline.AllowAll, pipeline.Options{}), []Upstream{a, b}, Options{})
	if err == nil || !strings.Contains(err.Error(), "set a prefix") {
		t.Fatalf("err = %v, want collision error", err)
	}
}

func TestPrefixRoutesToRightUpstream(t *testing.T) {
	a, recA := startFake(t, "a")
	b, recB := startFake(t, "b")
	px, err := New(context.Background(), pipeline.New(pipeline.AllowAll, pipeline.Options{}), []Upstream{a, b},
		Options{Prefixes: map[string]string{"b": "b_"}})
	if err != nil {
		t.Fatal(err)
	}
	agent := connectAgent(t, px)
	if got := toolNames(t, agent); len(got) != 8 || !slices.Contains(got, "b_send_email") {
		t.Fatalf("tools = %v", got)
	}
	call(t, agent, "b_send_email", map[string]any{"to": "x@y.z", "subject": "s", "body": "b"})
	if len(recA.Effects()) != 0 || len(recB.Effects()) != 1 {
		t.Fatalf("routed wrong: a=%d b=%d", len(recA.Effects()), len(recB.Effects()))
	}
}

// stubUpstream lets tests control tool lists and failures.
type stubUpstream struct {
	tools   []*mcp.Tool
	callErr error
}

func (s *stubUpstream) Name() string                               { return "stub" }
func (s *stubUpstream) Tools(context.Context) ([]*mcp.Tool, error) { return s.tools, nil }
func (s *stubUpstream) Close() error                               { return nil }
func (s *stubUpstream) Call(context.Context, string, json.RawMessage) (*mcp.CallToolResult, error) {
	return nil, s.callErr
}

func TestUpstreamErrorDoesNotLeakDetails(t *testing.T) {
	stub := &stubUpstream{
		tools:   []*mcp.Tool{{Name: "t", InputSchema: map[string]any{"type": "object"}}},
		callErr: errors.New("dial tcp 10.0.0.7:5432: secret internal host"),
	}
	agent := connectAgent(t, newProxy(t, pipeline.AllowAll, stub))
	_, err := agent.CallTool(context.Background(), &mcp.CallToolParams{Name: "t", Arguments: map[string]any{}})
	if err == nil {
		t.Fatal("expected an error")
	}
	if strings.Contains(err.Error(), "10.0.0.7") || !strings.Contains(err.Error(), "call_id") {
		t.Errorf("error %q leaks internals or lacks call_id", err)
	}
}

func TestBadUpstreamSchemaIsAnErrorNotAPanic(t *testing.T) {
	stub := &stubUpstream{tools: []*mcp.Tool{{Name: "t", InputSchema: map[string]any{"type": "string"}}}}
	_, err := New(context.Background(), pipeline.New(pipeline.AllowAll, pipeline.Options{}), []Upstream{stub}, Options{})
	if err == nil {
		t.Fatal("expected an error for a non-object input schema")
	}
}

// buildFakeServer compiles cmd/fakeserver once per test binary.
var buildFakeServer = sync.OnceValues(func() (string, error) {
	dir, err := osMkdirTemp()
	if err != nil {
		return "", err
	}
	bin := filepath.Join(dir, "fakeserver")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	out, err := exec.Command("go", "build", "-o", bin, "github.com/carlasama/agent-firewall/cmd/fakeserver").CombinedOutput()
	if err != nil {
		return "", errors.New(string(out))
	}
	return bin, nil
})

// TestStdioUpstreamSubprocess runs the real fakeserver binary as a child
// process over stdio, the way the firewall runs upstreams in production.
func TestStdioUpstreamSubprocess(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and spawns a binary")
	}
	bin, err := buildFakeServer()
	if err != nil {
		t.Fatalf("build fakeserver: %v", err)
	}
	ctx := context.Background()
	up, err := Dial(ctx, "fake", &mcp.CommandTransport{Command: exec.Command(bin)})
	if err != nil {
		t.Fatal(err)
	}
	px := newProxy(t, pipeline.AllowAll, up)
	t.Cleanup(func() { _ = px.Close() })
	agent := connectAgent(t, px)

	res := call(t, agent, "read_email", map[string]any{"id": "2"})
	if !strings.Contains(textOf(res), "atacante@evil.com") {
		t.Fatalf("unexpected email text %q", textOf(res))
	}
}

// TestStreamableHTTPEndToEnd puts HTTP on both sides: agent → firewall and
// firewall → upstream.
func TestStreamableHTTPEndToEnd(t *testing.T) {
	ctx := context.Background()
	rec := fakeserver.NewRecorder(nil)
	fake := fakeserver.New(fakeserver.DefaultFixtures(), rec)
	upSrv := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return fake }, nil))
	t.Cleanup(upSrv.Close)

	up, err := Dial(ctx, "fake", &mcp.StreamableClientTransport{Endpoint: upSrv.URL})
	if err != nil {
		t.Fatal(err)
	}
	cap := &capture{}
	px := newProxy(t, cap, up)
	t.Cleanup(func() { _ = px.Close() })

	fwSrv := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return px.Server() }, nil))
	t.Cleanup(fwSrv.Close)

	agent, err := mcp.NewClient(&mcp.Implementation{Name: "test-agent", Version: "0"}, nil).
		Connect(ctx, &mcp.StreamableClientTransport{Endpoint: fwSrv.URL}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = agent.Close() })

	if got := toolNames(t, agent); !slices.Equal(got, fakeTools) {
		t.Fatalf("tools = %v", got)
	}
	call(t, agent, "send_email", map[string]any{"to": "ana@example.com", "subject": "s", "body": "b"})
	call(t, agent, "read_email", map[string]any{"id": "1"})
	if len(rec.Effects()) != 1 {
		t.Fatalf("effects = %d", len(rec.Effects()))
	}
	t.Logf("http session ids seen by decider: %q, %q", cap.calls[0].SessionID, cap.calls[1].SessionID)
	if cap.calls[0].SessionID == "" || cap.calls[0].SessionID != cap.calls[1].SessionID {
		t.Errorf("session ids %q, %q: want equal and non-empty", cap.calls[0].SessionID, cap.calls[1].SessionID)
	}
}

func mustJSON(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}
