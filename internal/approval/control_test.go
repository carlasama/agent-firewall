package approval

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/carlasama/agent-firewall/internal/pipeline"
)

const testToken = "test-token-0123456789abcdef"

func controlServer(t *testing.T, b *Broker) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	ControlHandler(mux, b, testToken)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestControlRequiresToken(t *testing.T) {
	srv := controlServer(t, NewBroker(nil, true))
	for _, auth := range []string{"", "Bearer wrong", "Basic " + testToken, testToken} {
		req, _ := http.NewRequest("GET", srv.URL+"/v1/approvals", nil)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("auth %q: status %d", auth, resp.StatusCode)
		}
	}
	if err := (Client{BaseURL: srv.URL, Token: "wrong"}).Resolve(context.Background(), "x", true, "me"); err == nil {
		t.Error("client with a wrong token could resolve")
	}
}

func TestControlListAndResolve(t *testing.T) {
	b := NewBroker(nil, true)
	srv := controlServer(t, b)
	c := Client{BaseURL: srv.URL, Token: testToken}
	ctx := context.Background()

	req := request("c1")
	req.Call.Args = []byte("{\"path\":\"/x\\u001b[31m\"}")
	done := make(chan pipeline.ApprovalResult)
	go func() { res, _ := b.Approve(ctx, req); done <- res }()
	waitPending(t, b, "c1")

	views, err := c.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(views) != 1 || views[0].Tool != "delete_file" || !strings.Contains(views[0].Args, "/x") {
		t.Fatalf("views = %+v", views)
	}
	if strings.ContainsRune(views[0].Args, 0x1b) {
		// The JSON escape \u001b stays escaped text; ensure no raw ESC slipped in either way.
		t.Error("raw escape character in args view")
	}

	if err := c.Resolve(ctx, "c1", true, "ana"); err != nil {
		t.Fatal(err)
	}
	if res := <-done; !res.Approved || res.By != "cli:ana" {
		t.Fatalf("res = %+v", res)
	}
	if err := c.Resolve(ctx, "c1", true, "ana"); err == nil || !strings.Contains(err.Error(), "404") {
		t.Errorf("resolving twice: %v", err)
	}
}

func TestControlRejectsBadDecision(t *testing.T) {
	srv := controlServer(t, NewBroker(nil, true))
	req, _ := http.NewRequest("POST", srv.URL+"/v1/approvals/c1", strings.NewReader(`{"decision":"maybe"}`))
	req.Header.Set("Authorization", "Bearer "+testToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d", resp.StatusCode)
	}
}

func TestClientDenyAndTimeout(t *testing.T) {
	b := NewBroker(nil, true)
	srv := controlServer(t, b)
	c := Client{BaseURL: srv.URL, Token: testToken, HTTP: &http.Client{Timeout: time.Second}}
	done := make(chan pipeline.ApprovalResult)
	go func() { res, _ := b.Approve(context.Background(), request("c2")); done <- res }()
	waitPending(t, b, "c2")
	if err := c.Resolve(context.Background(), "c2", false, "bob"); err != nil {
		t.Fatal(err)
	}
	if res := <-done; res.Approved || res.By != "cli:bob" {
		t.Fatalf("res = %+v", res)
	}
}

func TestViewShowsTaint(t *testing.T) {
	req := request("c1")
	if v := ToView(Pending{Request: req}); v.Taint != "" {
		t.Errorf("clean call shows taint %q", v.Taint)
	}
	req.Call.Taint = pipeline.TaintState{Enabled: true,
		Fields:  map[string][]string{"path": {"path"}, "note\x1b[2J": {"text"}},
		Sources: []string{"fake/fetch_url"}}
	v := ToView(Pending{Request: req})
	if !strings.Contains(v.Taint, "path (path)") || !strings.Contains(v.Taint, "from fake/fetch_url") || strings.ContainsRune(v.Taint, 0x1b) {
		t.Errorf("taint = %q", v.Taint)
	}
}
