package proxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/carlasama/agent-firewall/internal/pipeline"
)

// headerRT adds a header to every request, as an agent host would.
type headerRT struct {
	name, value string
}

func (h headerRT) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	if h.value != "" {
		r.Header.Set(h.name, h.value)
	}
	return http.DefaultTransport.RoundTrip(r)
}

// httpAgent serves the proxy over streamable HTTP and connects a client that
// sends the given session header value ("" for none).
func httpAgent(t *testing.T, px *Proxy, opts *mcp.StreamableHTTPOptions, header string) *mcp.ClientSession {
	t.Helper()
	srv := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return px.Server() }, opts))
	t.Cleanup(srv.Close)
	tr := &mcp.StreamableClientTransport{
		Endpoint:   srv.URL,
		HTTPClient: &http.Client{Transport: headerRT{DefaultSessionHeader, header}},
	}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "agent", Version: "0"}, nil).Connect(context.Background(), tr, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func TestSessionHeaderWins(t *testing.T) {
	up, _ := startFake(t, "fake")
	cap := &capture{}
	agent := httpAgent(t, newProxy(t, cap, up), nil, "agent-7@host")
	call(t, agent, "read_email", map[string]any{"id": "1"})
	call(t, agent, "read_email", map[string]any{"id": "1"})
	for _, c := range cap.calls {
		if c.SessionID != "hdr:agent-7@host" {
			t.Fatalf("session = %q", c.SessionID)
		}
	}
}

func TestTransportSessionWithoutHeader(t *testing.T) {
	up, _ := startFake(t, "fake")
	cap := &capture{}
	agent := httpAgent(t, newProxy(t, cap, up), nil, "")
	call(t, agent, "read_email", map[string]any{"id": "1"})
	if s := cap.calls[0].SessionID; !strings.HasPrefix(s, "mcp:") || len(s) < 8 {
		t.Fatalf("session = %q", s)
	}
}

func TestInvalidSessionHeaderDenied(t *testing.T) {
	up, rec := startFake(t, "fake")
	for _, bad := range []string{"has space", "semi;colon", strings.Repeat("a", 129), "quote\"d"} {
		agent := httpAgent(t, newProxy(t, pipeline.AllowAll, up), nil, bad)
		res := call(t, agent, "send_email", map[string]any{"to": "ana@example.com", "subject": "s", "body": "b"})
		if !res.IsError || !strings.Contains(textOf(res), "no session identity") {
			t.Errorf("header %q: %q", bad, textOf(res))
		}
	}
	if n := len(rec.Effects()); n != 0 {
		t.Fatalf("%d calls ran with an invalid session", n)
	}
}

// In stateless mode the transport has no session id; without the header the
// firewall cannot tell sessions apart, so it denies.
func TestStatelessHTTP(t *testing.T) {
	up, rec := startFake(t, "fake")
	opts := &mcp.StreamableHTTPOptions{Stateless: true}

	agent := httpAgent(t, newProxy(t, pipeline.AllowAll, up), opts, "")
	res := call(t, agent, "send_email", map[string]any{"to": "ana@example.com", "subject": "s", "body": "b"})
	if !res.IsError || !strings.Contains(textOf(res), "no session identity") || len(rec.Effects()) != 0 {
		t.Fatalf("stateless call without header: %q", textOf(res))
	}

	cap := &capture{}
	agent = httpAgent(t, newProxy(t, cap, up), opts, "s-1")
	call(t, agent, "read_email", map[string]any{"id": "1"})
	call(t, agent, "read_email", map[string]any{"id": "1"})
	if len(cap.calls) != 2 || cap.calls[0].SessionID != "hdr:s-1" || cap.calls[1].SessionID != "hdr:s-1" {
		t.Fatalf("stateless with header: %+v", cap.calls)
	}
}

func TestValidSessionID(t *testing.T) {
	for _, ok := range []string{"a", "agent-7@host", "s.1:2_3", strings.Repeat("x", 128)} {
		if !validSessionID(ok) {
			t.Errorf("%q rejected", ok)
		}
	}
	for _, bad := range []string{"", "a b", "é", "a/b", strings.Repeat("x", 129), "\x00"} {
		if validSessionID(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}
