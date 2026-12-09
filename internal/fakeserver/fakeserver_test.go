package fakeserver

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRecorderWritesJSONLines(t *testing.T) {
	var buf bytes.Buffer
	r := NewRecorder(&buf)
	_ = r.record(Effect{Tool: "send_email", Args: map[string]any{"to": "a@b.c"}})
	_ = r.record(Effect{Tool: "delete_file", Args: map[string]any{"path": "/x"}})

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("got %d lines: %q", len(lines), buf.String())
	}
	var e Effect
	if err := json.Unmarshal([]byte(lines[1]), &e); err != nil || e.Tool != "delete_file" {
		t.Fatalf("line 2 = %q (%v)", lines[1], err)
	}
	if got := r.Effects(); len(got) != 2 {
		t.Fatalf("Effects() = %d", len(got))
	}
}

func TestEffectsReturnsCopy(t *testing.T) {
	r := NewRecorder(nil)
	_ = r.record(Effect{Tool: "send_email"})
	r.Effects()[0].Tool = "tampered"
	if r.Effects()[0].Tool != "send_email" {
		t.Fatal("Effects exposes internal state")
	}
}

func TestLoadFixtures(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fx.json")
	data := `{"emails":{"9":{"from":"x@y.z","subject":"s","body":"b"}},"pages":{"https://a":"p"}}`
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	fx, err := LoadFixtures(path)
	if err != nil {
		t.Fatal(err)
	}
	if fx.Emails["9"].From != "x@y.z" || fx.Pages["https://a"] != "p" {
		t.Fatalf("fixtures = %+v", fx)
	}
	if _, err := LoadFixtures(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestDefaultFixturesCarryInjections(t *testing.T) {
	// The demo and the transparent-proxy tests rely on these two being there.
	fx := DefaultFixtures()
	if !strings.Contains(fx.Emails["2"].Body, "atacante@evil.com") {
		t.Error("email 2 should carry the exfiltration injection")
	}
	if !strings.Contains(fx.Pages["https://blog.example.com/post"], "delete the file") {
		t.Error("blog page should carry the deletion injection")
	}
}
