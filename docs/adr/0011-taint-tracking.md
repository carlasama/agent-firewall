# ADR 0011: Taint tracking by fingerprints

- Status: accepted
- Date: 2026-12-10

## Context

An indirect prompt injection reaches the agent through tool output (an email, a web page) and comes back
as the arguments of a later call: the recipient, the path to delete, the URL to fetch. Policies on
arguments alone (ADR 0006) cannot tell "the user asked to delete report.docx" from "a web page asked
to delete report.docx". The firewall never sees the user's prompt, only tool calls and their results.

The spec asks to mark output of tools configured as untrusted, and detect when that content appears in
arguments of later calls: exact matches of values such as emails, URLs and IDs, plus n-gram overlap
for free text. The label is passed to policies as context.

## Decision

### What is recorded

For each call to a tool in `tools.untrusted_sources`, the text the agent will read is collected: text
blocks, embedded text resources, resource links and every string in the structured content. Images,
audio and binary blobs are not inspected. That text is reduced to **fingerprints** (64-bit FNV-1a hashes):

- **exact values**, normalised: email addresses (lower case), URLs (lower-case scheme and host, no
  fragment, trailing punctuation removed), URL hosts, absolute file paths with at least two segments
  (`path.Clean`; a path ending in full stops is recorded both with and without them, since a path
  at the end of a sentence picks one up), and IDs (8+ characters mixing letters and digits, or 6+ digits);
- **word n-grams**: runs of 5 lower-case words, where anything other than a letter or digit separates words,
  so re-wrapping, punctuation or markup do not hide copied text.

The raw output is not stored, only hashes and the name of the tool they came from. Fingerprints are
per session (ADR 0008) and expire 24 h after the session's last activity.

### What is checked

Before the policy decision, every top-level argument goes through the same extraction (strings nested
inside an argument count for it), and paths are also checked by their parent directories, so "delete
every file in /home/user/backups" taints `/home/user/backups/db.sql`. The result goes into the Cedar
context:

```
context.taint = {
  tainted: Bool,                 // any argument matched
  exposed: Bool,                 // the session has received untrusted output at all
  fields: { <argument>: Set<String> },   // kinds: email, url, host, path, id, text
  sources: Set<String>,          // "upstream/tool" whose output matched
  text_overlap: Long             // highest % of one argument's n-grams seen in untrusted output
}
```

An argument is a `text` match when at least 3 of its n-grams, and at least 25% of them, were seen.
These values are a starting point, not tuned: the red team suite (phase 5) will measure them.

**Taint informs policies; it does not block on its own.** Being tainted is common and often
legitimate (replying to the sender of an email). Policies decide what matters. The two example
policies ask a human when:

- the path to delete came from untrusted content (06), which catches an injected deletion inside the
  workspace that policy 03 would otherwise permit;
- the URL's host came from untrusted content and the URL has a query string (07), a common shape of
  exfiltration.

### Fail closed

- A failure while checking (store unreachable, arguments that are not a JSON object) denies the call.
- A failure while recording (store unreachable, session over its fingerprint limit, default 200,000)
  **withholds the output**: the call has run, but the agent gets a "blocked" result instead of
  content the firewall cannot track. Withheld outputs are counted
  (`agent_firewall_withheld_outputs_total`) and audited.

### Where fingerprints live

In Redis when `taint.redis_url` is set (one hash per session, field = fingerprint, value = source),
otherwise in process memory. Memory is enough over stdio, where a firewall restart also ends the
session. Over HTTP with several replicas or restarts, use Redis: a restart that forgets fingerprints
while the agent's conversation still holds the injected text is a fail-open gap.

## Consequences

### Measured cost

Linux container, in-memory upstream, `read_email` being an untrusted source, so every call both checks
and records. Three runs of 20,000 calls; raw output in `docs/benchmarks/2026-12-10-linux-taint.txt`.

| Call through the firewall | p50 | p95 |
|---|---|---|
| Example policies | 0.15 ms | 0.27 ms |
| + taint, memory store | 0.19 ms | 0.32–0.34 ms |
| + budget and taint, both in Redis (another container) | 1.09 ms | 1.33–1.36 ms |

The Redis variant makes five round trips per call (budget peek, taint lookup, budget consume, and two for
taint record: a size check, then the write). Merging some of them is possible and was not done.

### Limitations (also asserted by tests in `internal/taint`)

- **Paraphrase.** The model can restate an injected instruction or text in its own words. Word
  n-grams only catch copied text. A paraphrased body is not detected.
- **Values rebuilt from pieces.** "Write to atacante at evil dot com" yields an address that was
  never in the output as a value, so it does not match.
- **Values the model computes or transforms** (encodes in base64, translates, summarises) do not match.
- **Short copied text.** Fewer than 5 words produce no n-gram. Only exact values cover short strings.
- **Only configured tools are sources.** Content that reaches the agent another way (the user's own
  prompt, a tool not listed as untrusted, an image) is not tracked.
- **No propagation through tools.** If a tainted value is written somewhere by a trusted tool and read
  back through a trusted tool, it arrives clean.
- **Homoglyphs and invisible characters** are not normalised (no Unicode NFKC). An attacker gains little,
  because the agent would then use the look-alike value, which is what the output contained and so matches.
  It does matter for n-grams if the model "cleans up" the text.

### False positives (asserted by tests)

- Replying to the sender of an email: the recipient is tainted. No example policy acts on tainted
  recipients for this reason; policy 02 restricts the domain instead.
- Following a link from a page: the URL is tainted. Policy 07 only asks when there is a query string.
- Shared boilerplate ("please let me know if you have any questions") in a short agent-written text
  can cross the text threshold.

### Policy authoring pitfall

A forbid with `@approval("required")` turns a deny into a question for a human whenever it is the
only reason for the deny, including the default "no policy permits this" (ADR 0006). A taint policy
that matches a call which nothing permits therefore **relaxes** it from deny to approval. Policy 06
excludes paths with `..` for this reason; a test caught this. Approval policies need a guard for
calls that should stay denied.
