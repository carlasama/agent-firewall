// Package config loads and validates the Agent Firewall YAML configuration.
//
// Secrets never live in the file: any ${VAR} reference is expanded from the
// environment before parsing, and a reference to an unset variable is an error.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Config is the root of firewall.yaml.
type Config struct {
	Listen    Listen     `yaml:"listen"`
	Log       Log        `yaml:"log"`
	Upstreams []Upstream `yaml:"upstreams"`
	Tools     Tools      `yaml:"tools"`
	Policies  Policies   `yaml:"policies"`
	Audit     Audit      `yaml:"audit"`
	Metrics   Metrics    `yaml:"metrics"`
	Session   Session    `yaml:"session"`
	Budget    Budget     `yaml:"budget"`
	Approval  Approval   `yaml:"approval"`
	Taint     Taint      `yaml:"taint"`
}

// Tools classifies tools by name (the name on the upstream, without prefix).
// Each class becomes a Cedar action group: Action::"class:<name>".
type Tools struct {
	// UntrustedSources return content an attacker may control (email, web).
	UntrustedSources []string `yaml:"untrusted_sources"`
	// Sensitive have effects outside the agent (send, delete, pay).
	Sensitive []string `yaml:"sensitive"`
}

// Classes returns tool name → class names.
func (t Tools) Classes() map[string][]string {
	out := map[string][]string{}
	for _, n := range t.UntrustedSources {
		out[n] = append(out[n], "untrusted_source")
	}
	for _, n := range t.Sensitive {
		out[n] = append(out[n], "sensitive")
	}
	return out
}

// Policies locates the Cedar policy files.
type Policies struct {
	// Path is a .cedar file or a directory of them (not recursive). Relative
	// paths are resolved against the config file's directory.
	Path string `yaml:"path"`
}

// Audit configures the decision trail.
type Audit struct {
	// DatabaseURL is a Postgres connection string. Empty disables auditing,
	// which the firewall reports loudly at start-up.
	DatabaseURL string `yaml:"database_url"`
	// Buffer is how many records may wait to be written. Defaults to 4096.
	Buffer int `yaml:"buffer"`
}

// Metrics configures the Prometheus endpoint.
type Metrics struct {
	// Addr serves /metrics when set, e.g. "127.0.0.1:9090". Empty disables it.
	Addr string `yaml:"addr"`
}

// Session configures how the agent session is identified.
type Session struct {
	// Header carries the session id over HTTP. Defaults to X-Agent-Session.
	Header string `yaml:"header"`
}

// Budget limits each session. Empty RedisURL disables budgets.
type Budget struct {
	RedisURL       string             `yaml:"redis_url"`
	MaxCalls       int64              `yaml:"max_calls"`    // per session per window; 0 = unlimited
	MaxCostUSD     float64            `yaml:"max_cost_usd"` // estimated; 0 = unlimited
	Window         time.Duration      `yaml:"window"`       // default 24h
	DefaultCostUSD float64            `yaml:"default_cost_usd"`
	ToolCostsUSD   map[string]float64 `yaml:"tool_costs_usd"`
}

// Enabled reports whether budgets are on.
func (b Budget) Enabled() bool { return b.RedisURL != "" }

// Micros converts US dollars to millionths of a dollar.
func Micros(usd float64) int64 { return int64(math.Round(usd * 1e6)) }

// Taint configures taint tracking. It is on whenever tools.untrusted_sources
// lists at least one tool.
type Taint struct {
	// RedisURL stores fingerprints in Redis (shared by replicas, survives
	// restarts). Empty keeps them in memory.
	RedisURL           string        `yaml:"redis_url"`
	NGramSize          int           `yaml:"ngram_size"`           // words per n-gram; default 5
	MinNGramMatches    int           `yaml:"min_ngram_matches"`    // default 3
	TextOverlapPercent int           `yaml:"text_overlap_percent"` // default 25
	MaxPerSession      int           `yaml:"max_fingerprints_per_session"`
	TTL                time.Duration `yaml:"ttl"` // after the session's last activity; default 24h
}

// Approval configures human approval. Without a control address and without
// Slack, calls that need approval are denied.
type Approval struct {
	Timeout time.Duration `yaml:"timeout"` // default 2m; a timeout is a deny
	Control Control       `yaml:"control"`
	Slack   Slack         `yaml:"slack"`
}

// Enabled reports whether any approval channel is configured.
func (a Approval) Enabled() bool { return a.Control.Addr != "" }

// Control is the HTTP server for the approval API (used by the CLI) and for
// Slack's button callbacks.
type Control struct {
	Addr  string `yaml:"addr"`  // e.g. 127.0.0.1:9091
	Token string `yaml:"token"` // bearer token for the approval API; at least 32 characters
}

// Slack sends approval requests with buttons. Set every field or none.
type Slack struct {
	BotToken      string   `yaml:"bot_token"`
	Channel       string   `yaml:"channel"`
	SigningSecret string   `yaml:"signing_secret"`
	Approvers     []string `yaml:"approvers"` // Slack user ids allowed to approve
}

// Enabled reports whether any Slack field is set.
func (s Slack) Enabled() bool {
	return s.BotToken != "" || s.Channel != "" || s.SigningSecret != "" || len(s.Approvers) > 0
}

// Listen describes how the agent connects to the firewall.
type Listen struct {
	// Mode is "stdio" (the agent spawns the firewall) or "http" (streamable HTTP).
	Mode string `yaml:"mode"`
	// Addr is the listen address in http mode, e.g. "127.0.0.1:8080".
	Addr string `yaml:"addr"`
	// Path is the HTTP path that serves MCP in http mode. Defaults to "/mcp".
	Path string `yaml:"path"`
}

// Log configures structured logging.
type Log struct {
	Level  string `yaml:"level"`  // debug | info | warn | error
	Format string `yaml:"format"` // json | text
}

// Upstream is one MCP server whose tools the firewall exposes.
// Exactly one of Command or URL must be set.
type Upstream struct {
	Name string `yaml:"name"`
	// Command is argv for a stdio server spawned by the firewall.
	Command []string `yaml:"command"`
	// Env is extra environment for Command, appended to the firewall's own.
	Env map[string]string `yaml:"env"`
	// URL is the endpoint of a streamable HTTP server.
	URL string `yaml:"url"`
	// Prefix is prepended to every tool name this upstream exposes. Use it when
	// two upstreams have tools with the same name.
	Prefix string `yaml:"prefix"`
}

var envRef = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

// Load reads, expands and validates the file at path.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	c, err := Parse(raw, os.LookupEnv)
	if err != nil {
		return nil, err
	}
	if !filepath.IsAbs(c.Policies.Path) {
		c.Policies.Path = filepath.Join(filepath.Dir(path), c.Policies.Path)
	}
	return c, nil
}

// Parse decodes YAML, expands ${VAR} references with lookup, decodes strictly
// (unknown keys are errors, so a typo does not silently disable a setting),
// applies defaults and validates.
//
// Expansion happens inside already-parsed scalar values, never on the raw
// text: a value containing quotes, backslashes (Windows paths) or newlines
// stays one string and cannot change the structure of the file.
func Parse(raw []byte, lookup func(string) (string, bool)) (*Config, error) {
	var root yaml.Node
	if err := yaml.Unmarshal(raw, &root); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	var missing []string
	expandScalars(&root, func(s string) string {
		return envRef.ReplaceAllStringFunc(s, func(m string) string {
			name := envRef.FindStringSubmatch(m)[1]
			v, ok := lookup(name)
			if !ok {
				missing = append(missing, name)
			}
			return v
		})
	})
	if len(missing) > 0 {
		return nil, fmt.Errorf("config references unset environment variables: %s", strings.Join(missing, ", "))
	}

	// yaml.Node.Decode has no strict mode, so re-encode the expanded tree
	// (the encoder quotes values as needed) and decode that strictly.
	expanded, err := yaml.Marshal(&root)
	if err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	var c Config
	dec := yaml.NewDecoder(bytes.NewReader(expanded))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	c.applyDefaults()
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

// expandScalars applies f to the value of every scalar node except mapping
// keys, so ${VAR} can fill values but never invent setting names.
func expandScalars(n *yaml.Node, f func(string) string) {
	switch n.Kind {
	case yaml.ScalarNode:
		n.Value = f(n.Value)
	case yaml.MappingNode:
		for i := 1; i < len(n.Content); i += 2 {
			expandScalars(n.Content[i], f)
		}
	default:
		for _, c := range n.Content {
			expandScalars(c, f)
		}
	}
}

func (c *Config) applyDefaults() {
	if c.Listen.Mode == "" {
		c.Listen.Mode = "stdio"
	}
	if c.Listen.Path == "" {
		c.Listen.Path = "/mcp"
	}
	if c.Listen.Addr == "" {
		c.Listen.Addr = "127.0.0.1:8080"
	}
	if c.Log.Level == "" {
		c.Log.Level = "info"
	}
	if c.Log.Format == "" {
		c.Log.Format = "json"
	}
	if c.Audit.Buffer == 0 {
		c.Audit.Buffer = 4096
	}
	if c.Session.Header == "" {
		c.Session.Header = "X-Agent-Session"
	}
	if c.Budget.Window == 0 {
		c.Budget.Window = 24 * time.Hour
	}
	if c.Approval.Timeout == 0 {
		c.Approval.Timeout = 2 * time.Minute
	}
	if c.Taint.NGramSize == 0 {
		c.Taint.NGramSize = 5
	}
	if c.Taint.MinNGramMatches == 0 {
		c.Taint.MinNGramMatches = 3
	}
	if c.Taint.TextOverlapPercent == 0 {
		c.Taint.TextOverlapPercent = 25
	}
	if c.Taint.MaxPerSession == 0 {
		c.Taint.MaxPerSession = 200_000
	}
	if c.Taint.TTL == 0 {
		c.Taint.TTL = 24 * time.Hour
	}
}

// Validate reports every problem it finds, not just the first.
func (c *Config) Validate() error {
	var errs []error
	switch c.Listen.Mode {
	case "stdio", "http":
	default:
		errs = append(errs, fmt.Errorf("listen.mode must be stdio or http, got %q", c.Listen.Mode))
	}
	switch c.Log.Level {
	case "debug", "info", "warn", "error":
	default:
		errs = append(errs, fmt.Errorf("log.level must be debug, info, warn or error, got %q", c.Log.Level))
	}
	switch c.Log.Format {
	case "json", "text":
	default:
		errs = append(errs, fmt.Errorf("log.format must be json or text, got %q", c.Log.Format))
	}
	if len(c.Upstreams) == 0 {
		errs = append(errs, errors.New("at least one upstream is required"))
	}
	seen := map[string]bool{}
	for i, u := range c.Upstreams {
		where := fmt.Sprintf("upstreams[%d]", i)
		if u.Name == "" {
			errs = append(errs, fmt.Errorf("%s: name is required", where))
		} else if seen[u.Name] {
			errs = append(errs, fmt.Errorf("%s: duplicate name %q", where, u.Name))
		}
		seen[u.Name] = true
		hasCmd, hasURL := len(u.Command) > 0, u.URL != ""
		if hasCmd == hasURL {
			errs = append(errs, fmt.Errorf("%s (%s): set exactly one of command or url", where, u.Name))
		}
		if hasURL && len(u.Env) > 0 {
			errs = append(errs, fmt.Errorf("%s (%s): env only applies to command upstreams", where, u.Name))
		}
	}
	if c.Policies.Path == "" {
		// Without policies Cedar denies everything; requiring the path makes that
		// a start-up error instead of a confusing wall of blocked calls.
		errs = append(errs, errors.New("policies.path is required"))
	}
	if c.Audit.Buffer < 0 {
		errs = append(errs, errors.New("audit.buffer must be positive"))
	}
	for _, n := range append(slices.Clone(c.Tools.UntrustedSources), c.Tools.Sensitive...) {
		if strings.HasPrefix(n, "class:") {
			errs = append(errs, fmt.Errorf("tools: name %q uses the reserved prefix class:", n))
		}
	}
	errs = append(errs, c.validatePhase3()...)
	return errors.Join(errs...)
}

func (c *Config) validatePhase3() []error {
	var errs []error
	b := c.Budget
	if b.MaxCalls < 0 || b.MaxCostUSD < 0 || b.DefaultCostUSD < 0 {
		errs = append(errs, errors.New("budget: limits and costs cannot be negative"))
	}
	for tool, usd := range b.ToolCostsUSD {
		if usd < 0 {
			errs = append(errs, fmt.Errorf("budget.tool_costs_usd.%s cannot be negative", tool))
		}
	}
	if b.Enabled() && b.MaxCalls == 0 && b.MaxCostUSD == 0 {
		errs = append(errs, errors.New("budget: redis_url is set but neither max_calls nor max_cost_usd is"))
	}
	if b.Window < 0 {
		errs = append(errs, errors.New("budget.window cannot be negative"))
	}

	if t := c.Taint; t.NGramSize < 2 || t.NGramSize > 20 {
		errs = append(errs, errors.New("taint.ngram_size must be between 2 and 20"))
	}
	if t := c.Taint; t.TextOverlapPercent < 1 || t.TextOverlapPercent > 100 {
		errs = append(errs, errors.New("taint.text_overlap_percent must be between 1 and 100"))
	}
	if t := c.Taint; t.MinNGramMatches < 1 || t.MaxPerSession < 1000 || t.TTL < time.Minute {
		errs = append(errs, errors.New("taint: min_ngram_matches must be at least 1, max_fingerprints_per_session at least 1000 and ttl at least 1m"))
	}

	a := c.Approval
	if a.Timeout < 0 || a.Timeout > time.Hour {
		errs = append(errs, errors.New("approval.timeout must be between 0 and 1h"))
	}
	if a.Control.Addr != "" && len(a.Control.Token) < 32 {
		errs = append(errs, errors.New("approval.control.token must have at least 32 characters when control.addr is set"))
	}
	if a.Control.Addr == "" && a.Control.Token != "" {
		errs = append(errs, errors.New("approval.control.token is set but control.addr is not"))
	}
	if s := a.Slack; s.Enabled() {
		if s.BotToken == "" || s.Channel == "" || s.SigningSecret == "" || len(s.Approvers) == 0 {
			errs = append(errs, errors.New("approval.slack: set bot_token, channel, signing_secret and approvers together"))
		}
		if a.Control.Addr == "" {
			errs = append(errs, errors.New("approval.slack needs approval.control.addr to receive button clicks"))
		}
	}
	return errs
}
