package taint

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/carlasama/agent-firewall/internal/pipeline"
)

// Config tunes the tracker.
type Config struct {
	// Untrusted lists the tool names (as the upstream knows them) whose output
	// is recorded.
	Untrusted []string
	// NGram is the number of words per n-gram. Default 5.
	NGram int
	// An argument is a "text" match when at least MinMatches of its n-grams,
	// and at least TextPercent percent of them, appear in untrusted output.
	// Defaults 3 and 25.
	MinMatches  int
	TextPercent int
}

func (c *Config) defaults() {
	if c.NGram <= 0 {
		c.NGram = 5
	}
	if c.MinMatches <= 0 {
		c.MinMatches = 3
	}
	if c.TextPercent <= 0 {
		c.TextPercent = 25
	}
}

// Tracker implements pipeline.Taint.
type Tracker struct {
	store     Store
	cfg       Config
	untrusted map[string]bool
}

var _ pipeline.Taint = (*Tracker)(nil)

// New builds a tracker on store.
func New(store Store, cfg Config) *Tracker {
	cfg.defaults()
	t := &Tracker{store: store, cfg: cfg, untrusted: map[string]bool{}}
	for _, name := range cfg.Untrusted {
		t.untrusted[name] = true
	}
	return t
}

// Record fingerprints the output of untrusted tools. Other tools are ignored.
func (t *Tracker) Record(ctx context.Context, call pipeline.ToolCall, res *mcp.CallToolResult) error {
	if !t.untrusted[call.Tool] || res == nil {
		return nil
	}
	var hashes []uint64
	seen := map[uint64]bool{}
	for _, s := range resultStrings(res) {
		for _, h := range t.fingerprints(s) {
			if !seen[h] {
				seen[h] = true
				hashes = append(hashes, h)
			}
		}
	}
	return t.store.Add(ctx, call.SessionID, call.Upstream+"/"+call.Tool, hashes)
}

func (t *Tracker) fingerprints(s string) []uint64 {
	var out []uint64
	for _, v := range Values(s) {
		out = append(out, ValueHash(v))
	}
	return append(out, NGrams(Words(s), t.cfg.NGram)...)
}

// resultStrings collects the text an agent would read from a result: text
// blocks, embedded text resources, resource links and every string in the
// structured content. Images, audio and binary blobs are not inspected.
func resultStrings(res *mcp.CallToolResult) []string {
	var out []string
	for _, c := range res.Content {
		switch c := c.(type) {
		case *mcp.TextContent:
			out = append(out, c.Text)
		case *mcp.EmbeddedResource:
			if c.Resource != nil {
				out = append(out, c.Resource.URI, c.Resource.Text)
			}
		case *mcp.ResourceLink:
			out = append(out, c.URI, c.Name, c.Title, c.Description)
		}
	}
	if res.StructuredContent != nil {
		var v any
		raw, ok := res.StructuredContent.(json.RawMessage)
		if !ok {
			raw, _ = json.Marshal(res.StructuredContent)
		}
		if json.Unmarshal(raw, &v) == nil {
			out = appendStrings(out, v)
		}
	}
	return out
}

// appendStrings collects every string in a decoded JSON value, keys included.
func appendStrings(out []string, v any) []string {
	switch v := v.(type) {
	case string:
		out = append(out, v)
	case []any:
		for _, e := range v {
			out = appendStrings(out, e)
		}
	case map[string]any:
		for k, e := range v {
			out = appendStrings(append(out, k), e)
		}
	}
	return out
}

type fieldProbe struct {
	name   string
	values []uint64
	kinds  []string // kind of each value hash
	ngrams []uint64
}

// Check compares the call's arguments with the session's untrusted output.
func (t *Tracker) Check(ctx context.Context, call pipeline.ToolCall) (pipeline.TaintState, error) {
	probes, err := t.probe(call.Args)
	if err != nil {
		return pipeline.TaintState{}, err
	}
	var all []uint64
	for _, p := range probes {
		all = append(all, p.values...)
		all = append(all, p.ngrams...)
	}
	sources, exposed, err := t.store.Lookup(ctx, call.SessionID, all)
	if err != nil {
		return pipeline.TaintState{}, err
	}
	if len(sources) != len(all) {
		return pipeline.TaintState{}, errors.New("taint: store returned the wrong number of results")
	}

	st := pipeline.TaintState{Enabled: true, Exposed: exposed}
	srcSet := map[string]bool{}
	i := 0
	for _, p := range probes {
		kinds := map[string]bool{}
		var fieldSrc []string
		for j := range p.values {
			if s := sources[i+j]; s != "" {
				kinds[p.kinds[j]] = true
				fieldSrc = append(fieldSrc, s)
			}
		}
		i += len(p.values)
		matched := 0
		var textSrc []string
		for j := range p.ngrams {
			if s := sources[i+j]; s != "" {
				matched++
				textSrc = append(textSrc, s)
			}
		}
		if len(p.ngrams) > 0 {
			pct := matched * 100 / len(p.ngrams)
			st.TextOverlap = max(st.TextOverlap, pct)
			if matched >= t.cfg.MinMatches && pct >= t.cfg.TextPercent {
				kinds[KindText] = true
				fieldSrc = append(fieldSrc, textSrc...)
			}
		}
		i += len(p.ngrams)
		if len(kinds) == 0 {
			continue
		}
		if st.Fields == nil {
			st.Fields = map[string][]string{}
		}
		for k := range kinds {
			st.Fields[p.name] = append(st.Fields[p.name], k)
		}
		sort.Strings(st.Fields[p.name])
		for _, s := range fieldSrc {
			srcSet[s] = true
		}
	}
	for s := range srcSet {
		st.Sources = append(st.Sources, s)
	}
	slices.Sort(st.Sources)
	return st, nil
}

// probe fingerprints each top-level argument. Strings nested inside an
// argument count for that argument.
func (t *Tracker) probe(args json.RawMessage) ([]fieldProbe, error) {
	if len(args) == 0 || string(args) == "null" {
		return nil, nil
	}
	var obj map[string]any
	if err := json.Unmarshal(args, &obj); err != nil {
		return nil, fmt.Errorf("taint: arguments are not a JSON object: %w", err)
	}
	names := make([]string, 0, len(obj))
	for k := range obj {
		names = append(names, k)
	}
	sort.Strings(names) // deterministic order
	probes := make([]fieldProbe, 0, len(names))
	for _, name := range names {
		p := fieldProbe{name: name}
		seenV, seenN := map[uint64]bool{}, map[uint64]bool{}
		for _, s := range appendStrings(nil, obj[name]) {
			for _, v := range probeValues(s) {
				if h := ValueHash(v); !seenV[h] {
					seenV[h] = true
					p.values = append(p.values, h)
					p.kinds = append(p.kinds, v.Kind)
				}
			}
			for _, h := range NGrams(Words(s), t.cfg.NGram) {
				if !seenN[h] {
					seenN[h] = true
					p.ngrams = append(p.ngrams, h)
				}
			}
		}
		probes = append(probes, p)
	}
	return probes, nil
}
