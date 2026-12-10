package approval

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/carlasama/agent-firewall/internal/pipeline"
)

// SlackConfig configures the Slack notifier. Messages are sent with the Web
// API (chat.postMessage) and a bot token rather than an incoming webhook:
// the Web API returns the message timestamp needed to update the message
// later, and is the documented path for interactive messages.
type SlackConfig struct {
	BotToken      string   // xoxb-...
	Channel       string   // channel id, e.g. C0123456789
	SigningSecret string   // verifies that interaction requests come from Slack
	Approvers     []string // Slack user ids allowed to click; required

	APIBase           string // default https://slack.com/api (tests point it elsewhere)
	ResponseURLPrefix string // default https://hooks.slack.com/
	HTTP              *http.Client
	Now               func() time.Time
	Log               *slog.Logger
}

// Slack is a Notifier plus the handler for its buttons.
type Slack struct {
	cfg    SlackConfig
	broker *Broker

	mu   sync.Mutex
	msgs map[string]slackMsg // call id → posted message
}

type slackMsg struct{ channel, ts string }

// NewSlack validates cfg. Call Attach with the broker before serving.
func NewSlack(cfg SlackConfig) (*Slack, error) {
	var missing []string
	if cfg.BotToken == "" {
		missing = append(missing, "bot_token")
	}
	if cfg.Channel == "" {
		missing = append(missing, "channel")
	}
	if cfg.SigningSecret == "" {
		missing = append(missing, "signing_secret")
	}
	if len(cfg.Approvers) == 0 {
		missing = append(missing, "approvers")
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("slack approval: missing %s", strings.Join(missing, ", "))
	}
	if cfg.APIBase == "" {
		cfg.APIBase = "https://slack.com/api"
	}
	if cfg.ResponseURLPrefix == "" {
		cfg.ResponseURLPrefix = "https://hooks.slack.com/"
	}
	if cfg.HTTP == nil {
		cfg.HTTP = &http.Client{Timeout: 10 * time.Second}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	return &Slack{cfg: cfg, msgs: map[string]slackMsg{}}, nil
}

// Attach connects the notifier to the broker that resolves clicks.
func (s *Slack) Attach(b *Broker) { s.broker = b }

func (s *Slack) Name() string { return "slack" }

const (
	actionApprove = "af_approve"
	actionDeny    = "af_deny"
)

func plain(text string) map[string]any { return map[string]any{"type": "plain_text", "text": text} }

// requestBlocks renders the request. Everything an attacker may control goes
// into plain_text objects, which Slack does not parse for markup, mentions or
// links, after ForDisplay has removed control characters.
func requestBlocks(req pipeline.ApprovalRequest, actions bool, outcome string) []any {
	v := ToView(Pending{Request: req})
	summary := fmt.Sprintf("Session: %s\nUpstream: %s\nPolicies: %s\nReason: %s",
		v.SessionID, v.Upstream, strings.Join(v.PolicyIDs, ", "), v.Reason)
	if v.Taint != "" {
		summary += "\nUntrusted content in: " + v.Taint
	}
	blocks := []any{
		map[string]any{"type": "header", "text": plain(ForDisplay("Approval needed: "+v.Tool, 140))},
		map[string]any{"type": "section", "text": plain(ForDisplay(summary, 2900))},
		map[string]any{"type": "section", "text": plain(ForDisplay("Arguments:\n"+v.Args, 2900))},
	}
	if actions {
		blocks = append(blocks, map[string]any{
			"type": "actions", "block_id": "af:" + req.ID,
			"elements": []any{
				map[string]any{"type": "button", "action_id": actionApprove, "value": req.ID, "style": "primary", "text": plain("Approve")},
				map[string]any{"type": "button", "action_id": actionDeny, "value": req.ID, "style": "danger", "text": plain("Deny")},
			},
		})
	}
	if outcome != "" {
		blocks = append(blocks, map[string]any{"type": "section", "text": plain(outcome)})
	}
	return blocks
}

// fallbackText is the notification text. Slack parses it as mrkdwn, so it
// carries nothing the attacker controls.
func fallbackText(req pipeline.ApprovalRequest) string {
	return "Agent Firewall: a tool call needs approval (call " + req.ID + ")"
}

type slackResponse struct {
	OK      bool   `json:"ok"`
	Error   string `json:"error"`
	Channel string `json:"channel"`
	TS      string `json:"ts"`
}

func (s *Slack) api(ctx context.Context, method string, body any) (slackResponse, error) {
	var out slackResponse
	b, err := json.Marshal(body)
	if err != nil {
		return out, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.APIBase+"/"+method, bytes.NewReader(b))
	if err != nil {
		return out, err
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("Authorization", "Bearer "+s.cfg.BotToken)
	resp, err := s.cfg.HTTP.Do(req)
	if err != nil {
		return out, err
	}
	defer resp.Body.Close()
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return out, fmt.Errorf("slack %s: %s: %w", method, resp.Status, err)
	}
	if !out.OK {
		return out, fmt.Errorf("slack %s: %s", method, out.Error)
	}
	return out, nil
}

// Notify posts the request with Approve and Deny buttons.
func (s *Slack) Notify(ctx context.Context, req pipeline.ApprovalRequest) error {
	out, err := s.api(ctx, "chat.postMessage", map[string]any{
		"channel": s.cfg.Channel, "text": fallbackText(req), "blocks": requestBlocks(req, true, ""),
	})
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.msgs[req.ID] = slackMsg{channel: out.Channel, ts: out.TS}
	s.mu.Unlock()
	return nil
}

// Resolved replaces the buttons with the outcome, whichever channel decided.
func (s *Slack) Resolved(ctx context.Context, req pipeline.ApprovalRequest, res pipeline.ApprovalResult) {
	s.mu.Lock()
	m, ok := s.msgs[req.ID]
	delete(s.msgs, req.ID)
	s.mu.Unlock()
	if !ok {
		return
	}
	var outcome string
	switch {
	case res.TimedOut:
		outcome = "⏱ Timed out: the call was denied."
	case res.Approved:
		outcome = "✅ Approved by " + ForDisplay(res.By, 80)
	case res.By != "":
		outcome = "⛔ Denied by " + ForDisplay(res.By, 80)
	default:
		outcome = "⛔ Not approved: the call was denied."
	}
	if _, err := s.api(ctx, "chat.update", map[string]any{
		"channel": m.channel, "ts": m.ts, "text": fallbackText(req), "blocks": requestBlocks(req, false, outcome),
	}); err != nil {
		s.cfg.Log.Warn("slack: could not update approval message", "call_id", req.ID, "error", err)
	}
}

// maxSkew is how old a signed request may be, per Slack's guidance.
const maxSkew = 5 * time.Minute

// verify checks Slack's request signature: v0=hex(HMAC-SHA256(secret,
// "v0:" + timestamp + ":" + raw body)).
func (s *Slack) verify(r *http.Request, body []byte) error {
	ts := r.Header.Get("X-Slack-Request-Timestamp")
	sec, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return errors.New("missing or bad timestamp")
	}
	if d := s.cfg.Now().Sub(time.Unix(sec, 0)); d > maxSkew || d < -maxSkew {
		return errors.New("stale timestamp")
	}
	mac := hmac.New(sha256.New, []byte(s.cfg.SigningSecret))
	fmt.Fprintf(mac, "v0:%s:", ts)
	mac.Write(body)
	want := "v0=" + hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(want), []byte(r.Header.Get("X-Slack-Signature"))) {
		return errors.New("bad signature")
	}
	return nil
}

type interaction struct {
	Type string `json:"type"`
	User struct {
		ID       string `json:"id"`
		Username string `json:"username"`
	} `json:"user"`
	Actions []struct {
		ActionID string `json:"action_id"`
		Value    string `json:"value"`
	} `json:"actions"`
	ResponseURL string `json:"response_url"`
}

// InteractionsHandler handles button clicks (POST, form-encoded "payload").
// Slack needs a 200 within 3 seconds, so anything slow runs in the background.
func (s *Slack) InteractionsHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
		if err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		if err := s.verify(r, body); err != nil {
			s.cfg.Log.Warn("slack: rejected interaction", "error", err)
			http.Error(w, "invalid signature", http.StatusUnauthorized)
			return
		}
		form, err := url.ParseQuery(string(body))
		if err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		var in interaction
		if err := json.Unmarshal([]byte(form.Get("payload")), &in); err != nil {
			http.Error(w, "bad payload", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
		if in.Type != "block_actions" || len(in.Actions) == 0 || s.broker == nil {
			return
		}
		a := in.Actions[0]
		if a.ActionID != actionApprove && a.ActionID != actionDeny {
			return
		}
		if !slices.Contains(s.cfg.Approvers, in.User.ID) {
			s.cfg.Log.Warn("slack: click from a user who is not an approver", "user", in.User.ID, "call_id", a.Value)
			go s.ephemeral(in.ResponseURL, "You are not on this firewall's approvers list; your click was ignored.")
			return
		}
		if err := s.broker.Resolve(a.Value, a.ActionID == actionApprove, "slack:"+in.User.ID); errors.Is(err, ErrNotFound) {
			go s.ephemeral(in.ResponseURL, "This request was already resolved or has timed out.")
		}
	}
}

// ephemeral answers only the clicking user, through the response_url Slack
// sent. The URL is checked against Slack's host so a forged payload (which
// would need the signing secret anyway) cannot make the firewall call
// elsewhere.
func (s *Slack) ephemeral(responseURL, text string) {
	if !strings.HasPrefix(responseURL, s.cfg.ResponseURLPrefix) {
		return
	}
	b, _ := json.Marshal(map[string]any{"response_type": "ephemeral", "replace_original": false, "text": text})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, responseURL, bytes.NewReader(b))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.cfg.HTTP.Do(req)
	if err != nil {
		s.cfg.Log.Warn("slack: ephemeral reply failed", "error", err)
		return
	}
	resp.Body.Close()
}
