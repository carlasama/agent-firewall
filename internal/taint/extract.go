// Package taint tracks content from untrusted tool output (emails, web pages)
// through an agent session, and reports when it shows up in the arguments of a
// later call. See docs/adr/0011-taint-tracking.md.
//
// Untrusted output is reduced to fingerprints, 64-bit hashes of:
//
//   - exact values: email addresses, URLs, URL hosts, file paths and IDs;
//   - word n-grams (default 5 words) of the text, for copied free text.
//
// Arguments go through the same extraction and are looked up. The raw output
// is never stored.
package taint

import (
	"hash/fnv"
	"net/url"
	"path"
	"regexp"
	"strings"
	"unicode"
)

// Kinds of match.
const (
	KindEmail = "email"
	KindURL   = "url"
	KindHost  = "host"
	KindPath  = "path"
	KindID    = "id"
	KindText  = "text"
)

var (
	reEmail = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}`)
	reURL   = regexp.MustCompile(`(?i)\bhttps?://[^\s<>"'` + "`" + `]+`)
	// An absolute path with at least two segments, not inside a URL: it must
	// start the text or follow a space, quote, bracket or '='.
	rePath = regexp.MustCompile(`(?:^|[\s"'(\[=])(/[A-Za-z0-9._~\-]+(?:/+[A-Za-z0-9._~\-]+)+/?)`)
	reWord = regexp.MustCompile(`[A-Za-z0-9][A-Za-z0-9_\-]*[A-Za-z0-9]`)
)

// Value is one exact value found in text.
type Value struct{ Kind, Text string }

// Values extracts exact values, normalised so that trivial variations (case
// of an email or host, trailing punctuation, "/./" in a path) still match.
func Values(s string) []Value {
	var out []Value
	seen := map[Value]bool{}
	add := func(v Value) {
		if v.Text != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	for _, m := range reURL.FindAllString(s, -1) {
		m = strings.TrimRight(m, ".,;:!?)]}>")
		u, err := url.Parse(m)
		if err != nil || u.Host == "" {
			continue
		}
		u.Scheme, u.Host, u.Fragment = strings.ToLower(u.Scheme), strings.ToLower(u.Host), ""
		add(Value{KindURL, u.String()})
		add(Value{KindHost, u.Hostname()})
	}
	// Emails inside URLs (mailto, query strings) count as emails too.
	for _, m := range reEmail.FindAllString(s, -1) {
		add(Value{KindEmail, strings.ToLower(strings.Trim(m, "."))})
	}
	for _, m := range rePath.FindAllStringSubmatch(s, -1) {
		p := path.Clean(m[1])
		add(Value{KindPath, p})
		// A path that ends a sentence picks up the full stop ("delete
		// /x/report.docx."). Keep both spellings: a file name can end in a
		// dot, and an extra fingerprint only adds a match, never removes one.
		if t := strings.TrimRight(p, "."); t != p && strings.Count(t, "/") >= 2 {
			add(Value{KindPath, t})
		}
	}
	for _, w := range reWord.FindAllString(s, -1) {
		if isID(w) {
			add(Value{KindID, strings.ToLower(w)})
		}
	}
	return out
}

// isID accepts tokens that look like identifiers rather than words: at least
// 8 characters mixing letters and digits (INV-2026-0042, a1b2c3d4), or 6 or
// more digits (account numbers).
func isID(w string) bool {
	if len(w) > 64 {
		return false
	}
	var letters, digits int
	for _, r := range w {
		switch {
		case r >= '0' && r <= '9':
			digits++
		case unicode.IsLetter(r):
			letters++
		}
	}
	return (len(w) >= 8 && letters > 0 && digits > 0) || (letters == 0 && digits >= 6)
}

// Words splits text into lower-case words of letters and digits. Everything
// else (punctuation, markup, whitespace) separates words, so reformatting
// does not hide copied text.
func Words(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
}

// NGrams returns the hashes of every run of n consecutive words.
func NGrams(words []string, n int) []uint64 {
	if len(words) < n {
		return nil
	}
	out := make([]uint64, 0, len(words)-n+1)
	for i := 0; i+n <= len(words); i++ {
		h := fnv.New64a()
		h.Write([]byte("n\x00"))
		for _, w := range words[i : i+n] {
			h.Write([]byte(w))
			h.Write([]byte{0})
		}
		out = append(out, h.Sum64())
	}
	return out
}

// ValueHash fingerprints an exact value. The kind is part of the hash, so a
// path never matches an ID with the same text.
func ValueHash(v Value) uint64 {
	h := fnv.New64a()
	h.Write([]byte("v\x00" + v.Kind + "\x00" + v.Text))
	return h.Sum64()
}

// probeValues is Values plus, for each path, its parent directories with at
// least two segments: deleting /home/user/backups/db.sql matches untrusted
// text that said "delete every file in /home/user/backups".
func probeValues(s string) []Value {
	vals := Values(s)
	for _, v := range vals {
		if v.Kind != KindPath {
			continue
		}
		for dir := path.Dir(v.Text); strings.Count(dir, "/") >= 2; dir = path.Dir(dir) {
			vals = append(vals, Value{KindPath, dir})
		}
	}
	return vals
}
