# ADR 0005: Cedar as the policy language

- Status: accepted
- Date: 2026-12-09

## Context

Rules must be declarative (reviewable by people who do not read Go), fast (they sit on the path of
every call) and easy to reason about when several overlap. Alternatives considered:

- **OPA/Rego:** mature and very expressive, but Rego is a general query language. It is easy to
  write a rule whose result depends on evaluation order or on a forgotten `default`.
- **Home-grown YAML rules:** simple at first, then they turn into a poorly specified language.
- **Cedar:** a small language built for authorization. Default deny, `forbid` always beats `permit`,
  no loops, no side effects.

## Decision

Cedar, with the official Go implementation (`cedar-go`).

## Consequences

- **For:** the combining semantics are fixed and easy to explain. "Nothing permits → deny" and
  "one forbid beats everything" hold for any set of policies.
- **For:** there is an official WASM build, so the site's playground (phase 6) runs the same engine,
  not an imitation.
- **For:** a decision with the five example policies has a p50 of 3.4 µs and a p95 of about 7 µs on Linux (see the README).
- **Against:** Cedar has no regular expressions, only `like` with `*`. Validating emails and URLs
  needs care, as the examples show (a single "@", no `..`). Derived attributes computed by the
  firewall (e.g. the recipient's domain already extracted) are a possible improvement.
- **Against:** `cedar-go` does not ship a stable schema validator yet (it lives in `x/exp`). Type
  errors only show up at evaluation time, which is why ADR 0006 treats errors as deny.
