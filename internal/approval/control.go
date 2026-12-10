package approval

import (
	"github.com/carlasama/agent-firewall/internal/pipeline"

	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// View is a pending request as the control API shows it. Every text field is
// already safe to print (see ForDisplay).
type View struct {
	ID        string   `json:"id"`
	SessionID string   `json:"session_id"`
	Upstream  string   `json:"upstream"`
	Tool      string   `json:"tool"`
	Args      string   `json:"args"`
	PolicyIDs []string `json:"policy_ids"`
	Reason    string   `json:"reason"`
	// Taint summarises arguments that carried untrusted content, e.g.
	// "path (path) from fake/fetch_url". Empty when none did.
	Taint        string    `json:"taint,omitempty"`
	WaitingSince time.Time `json:"waiting_since"`
}

const maxArgsDisplay = 4000

// ToView renders a pending request for humans.
func ToView(p Pending) View {
	r := p.Request
	ids := make([]string, len(r.Verdict.PolicyIDs))
	for i, id := range r.Verdict.PolicyIDs {
		ids[i] = ForDisplay(id, 100)
	}
	return View{
		ID:           ForDisplay(r.ID, 64),
		SessionID:    ForDisplay(r.Call.SessionID, 128),
		Upstream:     ForDisplay(r.Call.Upstream, 100),
		Tool:         ForDisplay(r.Call.Tool, 100),
		Args:         ForDisplay(prettyJSON(r.Call.Args), maxArgsDisplay),
		PolicyIDs:    ids,
		Reason:       ForDisplay(r.Verdict.Reason, 300),
		Taint:        ForDisplay(taintSummary(r.Call.Taint), 300),
		WaitingSince: p.Since,
	}
}

func prettyJSON(raw []byte) string {
	var buf bytes.Buffer
	if err := json.Indent(&buf, raw, "", "  "); err != nil {
		return string(raw)
	}
	return buf.String()
}

// resolveBody is the POST body of /v1/approvals/{id}.
type resolveBody struct {
	Decision string `json:"decision"` // approve | deny
	By       string `json:"by"`
}

// ControlHandler serves the control API on mux. Every request needs
// "Authorization: Bearer <token>": the API listens on localhost by default,
// and the agent itself may be able to reach localhost (a fetch tool, for
// example), so network position alone must not be enough to approve.
func ControlHandler(mux *http.ServeMux, b *Broker, token string) {
	auth := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			if !ok || subtle.ConstantTimeCompare([]byte(got), []byte(token)) != 1 {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			next(w, r)
		}
	}
	mux.HandleFunc("GET /v1/approvals", auth(func(w http.ResponseWriter, _ *http.Request) {
		pending := b.Pending()
		views := make([]View, len(pending))
		for i, p := range pending {
			views[i] = ToView(p)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(views)
	}))
	mux.HandleFunc("POST /v1/approvals/{id}", auth(func(w http.ResponseWriter, r *http.Request) {
		var body resolveBody
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil {
			http.Error(w, "invalid JSON body", http.StatusBadRequest)
			return
		}
		var approved bool
		switch body.Decision {
		case "approve":
			approved = true
		case "deny":
		default:
			http.Error(w, `decision must be "approve" or "deny"`, http.StatusBadRequest)
			return
		}
		by := "cli:" + ForDisplay(strings.TrimSpace(body.By), 64)
		if err := b.Resolve(r.PathValue("id"), approved, by); errors.Is(err, ErrNotFound) {
			http.Error(w, "no pending approval with that id (resolved or timed out)", http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
}

// Client talks to the control API; the CLI uses it.
type Client struct {
	BaseURL string // e.g. http://127.0.0.1:9091
	Token   string
	HTTP    *http.Client
}

func (c Client) do(ctx context.Context, method, path string, body any, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.BaseURL, "/")+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(msg)))
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	return nil
}

// List returns pending requests.
func (c Client) List(ctx context.Context) ([]View, error) {
	var v []View
	return v, c.do(ctx, http.MethodGet, "/v1/approvals", nil, &v)
}

// Resolve approves or denies a pending request.
func (c Client) Resolve(ctx context.Context, id string, approve bool, by string) error {
	d := "deny"
	if approve {
		d = "approve"
	}
	return c.do(ctx, http.MethodPost, "/v1/approvals/"+url.PathEscape(id), resolveBody{Decision: d, By: by}, nil)
}

// taintSummary renders which arguments came from untrusted output, so the
// person approving knows why the call is suspect.
func taintSummary(t pipeline.TaintState) string {
	if !t.Tainted() {
		return ""
	}
	names := make([]string, 0, len(t.Fields))
	for name := range t.Fields {
		names = append(names, name)
	}
	sort.Strings(names)
	parts := make([]string, len(names))
	for i, name := range names {
		parts[i] = name + " (" + strings.Join(t.Fields[name], ", ") + ")"
	}
	return strings.Join(parts, "; ") + " from " + strings.Join(t.Sources, ", ")
}
