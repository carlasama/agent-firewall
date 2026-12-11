# ADR 0013: The policy playground runs Cedar in the browser

- Status: accepted
- Date: 2026-12-10

## Context

The site has a playground where a reader edits Cedar policies and decides a tool call. The spec asks
for Cedar in WebAssembly. The firewall decides with `cedar-go` (ADR 0005), which has no supported
WebAssembly build; the official WebAssembly package, `@cedar-policy/cedar-wasm`, is the Rust
implementation. Options:

| Option | Same engine as the firewall | Hosting | Notes |
|---|---|---|---|
| `cedar-go` compiled to WASM with Go's `GOOS=js` | yes | static | unsupported path, a large Go runtime in the page, and glue code we would own |
| `@cedar-policy/cedar-wasm` (Rust) | no | static | official package, 4.4 MB module |
| A server endpoint that runs the firewall's engine | yes | needs a server | the site would no longer be static, and it would accept policies from anyone |

## Decision

`@cedar-policy/cedar-wasm` 4.15.0, behind `site/src/lib/cedar.ts`, which builds the same request as
`internal/policy/engine.go` and applies the same two rules on top of Cedar (an evaluation error
denies; a deny caused only by `@approval("required")` forbids becomes approval).

The 37 example-policy cases moved to `internal/policy/testdata/example_cases.json`. The Go test and
the site's test both run them, against `cedar-go` and against the WebAssembly build respectively.

## Consequences

- Two Cedar implementations can differ. On the example policies and the 37 cases they agree, and a
  disagreement there fails a test. On policies a reader writes, they can still differ, for example
  in error messages or in a feature one implementation has not shipped yet. The page says which
  engine it uses.
- The playground does not simulate budgets, approvals or taint detection: the reader states which
  arguments are tainted. The page says so.
- The module is 4.4 MB and loads only on the playground page.
- The site stays static and accepts no input on a server.
