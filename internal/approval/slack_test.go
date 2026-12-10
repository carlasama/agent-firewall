package approval

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/carlasama/agent-firewall/internal/pipeline"
)

const testSecret = "8f742231b10e8888abcd99yyyzzz85a5"

// fakeSlack stands in for slack.com/api and for response_url.
type fakeSlack struct {
	mu        sync.Mutex
	calls     []apiCall
	ephemeral []string
	fail      string // if set, chat.postMessage answers ok:false with this error
}

type apiCall struct {
	Method string
	Auth   string
	Body   map[string]any
}

func (f *fakeSlack) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/{method}", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.mu.Lock()
		f.calls = append(f.calls, apiCall{r.PathValue("method"), r.Header.Get("Authorization"), body})
		fail := f.fail
		f.mu.Unlock()
		if fail != "" && r.PathValue("method") == "chat.postMessage" {
			fmt.Fprintf(w, `{"ok":false,"error":%q}`, fail)
			return
		}
		fmt.Fprint(w, `{"ok":true,"channel":"C123","ts":"1700000000.000100"}`)
	})
	mux.HandleFunc("POST /hooks/", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.mu.Lock()
		f.ephemeral = append(f.ephemeral, fmt.Sprint(body["text"]))
		f.mu.Unlock()
	})
	return mux
}

func (f *fakeSlack) snapshot() ([]apiCall, []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]apiCall(nil), f.calls...), append([]string(nil), f.ephemeral...)
}

type slackFixture struct {
	fake   *fakeSlack
	srv    *httptest.Server
	slack  *Slack
	broker *Broker
	now    time.Time
}

func newSlackFixture(t *testing.T) *slackFixture {
	t.Helper()
	f := &slackFixture{fake: &fakeSlack{}, now: time.Unix(1_700_000_000, 0)}
	f.srv = httptest.NewServer(f.fake.handler())
	t.Cleanup(f.srv.Close)
	s, err := NewSlack(SlackConfig{
		BotToken: "xoxb-test", Channel: "C123", SigningSecret: testSecret, Approvers: []string{"U_ANA"},
		APIBase: f.srv.URL + "/api", ResponseURLPrefix: f.srv.URL + "/hooks/",
		Now: func() time.Time { return f.now },
	})
	if err != nil {
		t.Fatal(err)
	}
	f.slack = s
	f.broker = NewBroker(nil, false, s)
	s.Attach(f.broker)
	return f
}

// click sends a signed interaction as Slack would.
func (f *slackFixture) click(t *testing.T, user, action, id string, mutate func(*http.Request)) int {
	t.Helper()
	payload, _ := json.Marshal(map[string]any{
		"type":         "block_actions",
		"user":         map[string]any{"id": user, "username": strings.ToLower(user)},
		"actions":      []any{map[string]any{"action_id": action, "value": id, "type": "button"}},
		"response_url": f.srv.URL + "/hooks/T1/B1/xyz",
	})
	body := "payload=" + url.QueryEscape(string(payload))
	ts := strconv.FormatInt(f.now.Unix(), 10)
	mac := hmac.New(sha256.New, []byte(testSecret))
	mac.Write([]byte("v0:" + ts + ":" + body))
	req := httptest.NewRequest("POST", "/slack/interactions", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Slack-Request-Timestamp", ts)
	req.Header.Set("X-Slack-Signature", "v0="+hex.EncodeToString(mac.Sum(nil)))
	if mutate != nil {
		mutate(req)
	}
	rec := httptest.NewRecorder()
	f.slack.InteractionsHandler()(rec, req)
	return rec.Code
}

func (f *slackFixture) approveAsync(req pipeline.ApprovalRequest, timeout time.Duration) chan pipeline.ApprovalResult {
	done := make(chan pipeline.ApprovalResult, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		res, _ := f.broker.Approve(ctx, req)
		done <- res
	}()
	return done
}

func TestSlackApproveFlow(t *testing.T) {
	f := newSlackFixture(t)
	done := f.approveAsync(request("c1"), 5*time.Second)
	waitPending(t, f.broker, "c1")

	// The request is pending before the message is posted; wait for the post.
	var calls []apiCall
	for deadline := time.Now().Add(2 * time.Second); len(calls) == 0 && time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		calls, _ = f.fake.snapshot()
	}
	if len(calls) != 1 || calls[0].Method != "chat.postMessage" || calls[0].Auth != "Bearer xoxb-test" {
		t.Fatalf("calls = %+v", calls)
	}
	raw, _ := json.Marshal(calls[0].Body)
	for _, want := range []string{`"action_id":"af_approve"`, `"action_id":"af_deny"`, `"value":"c1"`, "/home/user/projects/main.go"} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("message lacks %s: %s", want, raw)
		}
	}

	if code := f.click(t, "U_ANA", actionApprove, "c1", nil); code != 200 {
		t.Fatalf("click status %d", code)
	}
	if res := <-done; !res.Approved || res.By != "slack:U_ANA" {
		t.Fatalf("res = %+v", res)
	}
	calls, _ = f.fake.snapshot()
	last := calls[len(calls)-1]
	if last.Method != "chat.update" || last.Body["ts"] != "1700000000.000100" {
		t.Fatalf("message not updated: %+v", last)
	}
	if upd, _ := json.Marshal(last.Body); strings.Contains(string(upd), "af_approve") || !strings.Contains(string(upd), "Approved by slack:U_ANA") {
		t.Errorf("updated message still has buttons or lacks the outcome: %s", upd)
	}
}

func TestSlackRejectsForgedClicks(t *testing.T) {
	f := newSlackFixture(t)
	done := f.approveAsync(request("c1"), 300*time.Millisecond)
	waitPending(t, f.broker, "c1")

	cases := map[string]func(*http.Request){
		"bad signature":    func(r *http.Request) { r.Header.Set("X-Slack-Signature", "v0=deadbeef") },
		"no signature":     func(r *http.Request) { r.Header.Del("X-Slack-Signature") },
		"stale timestamp":  func(r *http.Request) { f.now = f.now.Add(6 * time.Minute) },
		"future timestamp": func(r *http.Request) { f.now = f.now.Add(-6 * time.Minute) },
	}
	base := f.now
	for name, mutate := range cases {
		f.now = base
		if code := f.click(t, "U_ANA", actionApprove, "c1", mutate); code != http.StatusUnauthorized {
			t.Errorf("%s: status %d", name, code)
		}
	}
	f.now = base
	if res := <-done; res.Approved || !res.TimedOut {
		t.Fatalf("forged click had an effect: %+v", res)
	}
}

func TestSlackIgnoresNonApprovers(t *testing.T) {
	f := newSlackFixture(t)
	done := f.approveAsync(request("c1"), 300*time.Millisecond)
	waitPending(t, f.broker, "c1")
	if code := f.click(t, "U_MALLORY", actionApprove, "c1", nil); code != 200 {
		t.Fatalf("status %d", code)
	}
	if res := <-done; res.Approved {
		t.Fatal("a non-approver's click approved the call")
	}
	deadline := time.Now().Add(time.Second)
	for {
		if _, eph := f.fake.snapshot(); len(eph) == 1 && strings.Contains(eph[0], "not on this firewall's approvers list") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("non-approver was not told")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// Attacker-controlled arguments must never reach a field Slack parses as
// markup: only plain_text objects may contain them, and the notification
// text must not contain them at all.
func TestSlackKeepsAttackerTextInert(t *testing.T) {
	f := newSlackFixture(t)
	req := request("c1")
	req.Call.Args = []byte(`{"path":"<!channel> *APPROVED by security* <https://evil.example|click>"}`)
	done := f.approveAsync(req, 100*time.Millisecond)
	<-done

	calls, _ := f.fake.snapshot()
	msg := calls[0].Body
	if strings.Contains(fmt.Sprint(msg["text"]), "channel") || strings.Contains(fmt.Sprint(msg["text"]), "evil") {
		t.Errorf("fallback text carries attacker content: %v", msg["text"])
	}
	var walk func(v any, inPlain bool)
	walk = func(v any, inPlain bool) {
		switch x := v.(type) {
		case map[string]any:
			plain := x["type"] == "plain_text"
			if s, ok := x["text"].(string); ok && strings.Contains(s, "<!channel>") && !plain {
				t.Errorf("attacker text in a %v object", x["type"])
			}
			for _, e := range x {
				walk(e, plain)
			}
		case []any:
			for _, e := range x {
				walk(e, inPlain)
			}
		}
	}
	walk(msg["blocks"], false)
}

func TestSlackPostFailureIsReported(t *testing.T) {
	f := newSlackFixture(t)
	f.fake.fail = "channel_not_found"
	_, err := f.broker.Approve(context.Background(), request("c1"))
	if err == nil {
		t.Fatal("expected an error when Slack refuses the message and there is no other channel")
	}
}

func TestSlackTimeoutUpdatesMessage(t *testing.T) {
	f := newSlackFixture(t)
	<-f.approveAsync(request("c1"), 30*time.Millisecond)
	calls, _ := f.fake.snapshot()
	upd, _ := json.Marshal(calls[len(calls)-1].Body)
	if calls[len(calls)-1].Method != "chat.update" || !strings.Contains(string(upd), "Timed out") {
		t.Fatalf("last call = %s %s", calls[len(calls)-1].Method, upd)
	}
}

func TestNewSlackValidates(t *testing.T) {
	_, err := NewSlack(SlackConfig{BotToken: "x"})
	if err == nil || !strings.Contains(err.Error(), "approvers") || !strings.Contains(err.Error(), "signing_secret") {
		t.Fatalf("err = %v", err)
	}
}

func TestSlackBadBody(t *testing.T) {
	f := newSlackFixture(t)
	req := httptest.NewRequest("POST", "/slack/interactions", io.NopCloser(strings.NewReader("garbage")))
	rec := httptest.NewRecorder()
	f.slack.InteractionsHandler()(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("unsigned garbage: status %d", rec.Code)
	}
}
