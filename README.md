# Agent Firewall

**An MCP proxy that enforces security policy on every tool call an AI agent makes, outside the model, where the prompt cannot reach.**

```
MCP client (agent) ──▶ [ Agent Firewall ] ──▶ MCP servers (tools)
                        decide (Cedar) · taint tracking · budget (Redis) · ask a human (CLI, Slack)
                        audit (Postgres) · measure (Prometheus)
```

## Status

Built one phase at a time.

| Phase | Scope | State |
|---|---|---|
| 1 | Transparent proxy (stdio and streamable HTTP) | ✅ done |
| 2 | Cedar policies, Postgres audit trail, metrics | ✅ done |
| 3 | Budget (Redis) and human approval (CLI, Slack) | ✅ done |
| 4 | Taint tracking | ✅ done |
| 5 | Red team suite | ✅ done |
| 6 | Website (landing page, docs, red team results, policy playground) | ✅ done |

**Red team metrics** ([full report](redteam/results/report.md)): a scripted agent that obeys every
injection it can parse, 23 attack and 22 legitimate scenarios, 30 runs each, with the example policies
and no approver. With the firewall, 19 of 23 attack scenarios were blocked in every run (82.6%,
95% CI 62.9–93.0%), and the other 4 got through in every run; without it, all 23 succeeded. 7 of 22
legitimate scenarios were refused or held for approval (31.8%, 95% CI 16.4–52.7%), but those
scenarios were chosen to probe the policies' edges, so that is not a rate users would see. No language
model was measured ([ADR 0012](docs/adr/0012-red-team-scripted-agent.md)).
**Website:** <https://carlasama.github.io/agent-firewall/>, built from [`site/`](site/) (Astro + Starlight)
by GitHub Actions. It reads the policies,
ADRs and red team results from the repository, and its policy playground runs Cedar in the browser.

## What works today

- **MCP proxy.** The firewall presents itself to the agent as a single MCP server and re-exposes
  the tools of one or more upstreams (stdio or streamable HTTP).
- **Cedar policies.** Each call becomes a Cedar request (session, tool, upstream, arguments) and is
  allowed, denied or flagged for human approval ([ADR 0006](docs/adr/0006-policy-model.md)). Seven
  example policies, each explaining the attack it stops, live in [`policies/examples/`](policies/examples/).
- **Fail closed** ([ADR 0002](docs/adr/0002-fail-closed.md)): an error, panic or invalid decision in
  the engine blocks the call. An error while evaluating any policy blocks it too, because Cedar on
  its own would just skip the failing policy.
- **Postgres audit trail**: asynchronous, append-only (triggers reject `UPDATE`/`DELETE`/`TRUNCATE`),
  queryable with the `audit` subcommand ([ADR 0007](docs/adr/0007-async-audit.md)).
- **Taint tracking**: output of untrusted tools (emails, web pages) is fingerprinted, never stored
  as text. Exact values (emails, URLs, hosts, paths, IDs) and 5-word n-grams are recorded. Each
  later call is checked against them, and policies see which arguments carry untrusted content as
  `context.taint`. This catches, for example, a page that asks the agent to delete a file inside the
  workspace, which the path rules alone would allow. It does **not** catch paraphrased or rebuilt
  content; the limitations are listed in [ADR 0011](docs/adr/0011-taint-tracking.md) and asserted by tests.
  Output that cannot be recorded is withheld from the agent.
- **Per-session budget** in Redis: a limit on calls and on estimated cost per session and time
  window, checked atomically. Usage is visible to policies as `context.budget`. Only allowed calls
  count. If Redis is down or hangs, calls are denied when a 0.5 s per-operation deadline expires (measured:
  0.50 s with Redis stopped and with it frozen)
  ([ADR 0009](docs/adr/0009-session-budget.md)).
- **Human approval**: a policy marked `@approval("required")` holds the call until a person approves
  or denies it with the CLI (`agent-firewall approvals`, `approve <id>`, `deny <id>`) or with Slack
  buttons. A timeout denies ([ADR 0010](docs/adr/0010-human-approval.md)). Slack is tested only
  against a fake Slack API, not a real workspace.
- **Session identity** from the `X-Agent-Session` header, the MCP session id, or a per-connection id
  over stdio. A call with no identity is denied ([ADR 0008](docs/adr/0008-session-identity.md)).
- **Prometheus metrics**: decisions by type and tool, blocks by policy, decision and upstream
  latency histograms, approvals by result and wait time, lost audit records.
- **Fake MCP server** (`read_email`, `fetch_url`, `send_email`, `delete_file`) whose fixtures include
  prompt injections, and which records side effects instead of performing them.

## Quick start

### Docker Compose

```sh
cp .env.example .env   # then replace both values with random ones
docker compose up --build
```

MCP endpoint at `http://localhost:8080/mcp`, metrics at `http://localhost:9090/metrics`, approval
API at `http://localhost:9091` (bearer token). Send `X-Agent-Session: <id>` to name the session.

Approve or deny calls that a policy holds for a human:

```sh
alias af='docker compose exec firewall agent-firewall'
af approvals -config /etc/agent-firewall/firewall.yaml
```

```
── approval fe0790914121becc ── waiting since 00:40:14
  session:  hdr:smoke-1
  tool:     fake/delete_file
  policies: delete-outside-workspace-needs-approval
  reason:   deleting outside the workspace needs a human to approve
  arguments:
    │ {
    │   "path": "/home/user/old.txt"
    │ }
  approve: agent-firewall approve fe0790914121becc
  deny:    agent-firewall deny fe0790914121becc
```

```sh
af approve fe0790914121becc -config /etc/agent-firewall/firewall.yaml -by carla
```

Query the audit trail:

```sh
docker compose exec firewall agent-firewall audit -config /etc/agent-firewall/firewall.yaml -decision deny -since 1h
```

```
TIME                 SESSION      TOOL              DECISION  POLICIES                                 REASON
2026-12-10 00:40:17  hdr:smoke-1  fake/delete_file  deny      delete-outside-workspace-needs-approval  approval denied by cli:carla: deleting outside th…
2026-12-10 00:40:14  hdr:smoke-1  fake/delete_file  allow     delete-outside-workspace-needs-approval  approved by cli:carla
2026-12-10 00:39:37  hdr:smoke-1  fake/read_email   deny                                               budget unavailable (fail closed)
2026-12-10 00:37:36  hdr:smoke-1  fake/delete_file  deny      delete-outside-workspace-needs-approval  approval timed out: deleting outside the workspac…
```

### Local (Go 1.26+)

```sh
cp firewall.example.yaml firewall.yaml   # delete the audit and budget sections to run without Postgres or Redis
go build -o bin/ ./cmd/...
go test ./...
```

To use it with an MCP client over stdio:

```json
{ "command": "bin/agent-firewall", "args": ["-config", "firewall.yaml"] }
```

Postgres and Redis integration tests run when the services are available (without Redis, budget
tests use an in-process fake, miniredis):

```sh
docker compose up -d postgres redis
export AGENT_FIREWALL_TEST_DATABASE_URL="postgres://firewall:$POSTGRES_PASSWORD@localhost:5432/firewall_test?sslmode=disable"
export AGENT_FIREWALL_TEST_REDIS_URL="redis://localhost:6379/15"
go test ./...
```

### Website

```sh
cd site
npm ci
npm test && npm run build   # unit tests, type check, static build, link check
npm run preview             # http://localhost:4321
```

See [`site/README.md`](site/README.md).

## Example policy

```cedar
// Only allow email to a single @example.com recipient.
@id("email-internal-only")
permit (principal, action == Action::"send_email", resource)
when {
  context.args has to &&
  context.args.to like "*@example.com" &&
  !(context.args.to like "*@*@*")
};
```

The examples are tested together against 37 scenarios, including bypass attempts (two recipients
in one field, look-alike domains, `..` in paths, SSRF to `169.254.169.254`) and tainted arguments:
[`internal/policy/testdata/example_cases.json`](internal/policy/testdata/example_cases.json), run by
[`internal/policy/examples_test.go`](internal/policy/examples_test.go) and by the site's playground tests.

## Measured performance

Go benchmarks on Linux (Docker, WSL2), AMD Ryzen 7 5700X, Go 1.27.5, everything in memory with no
network. Five runs of 3 s each; ranges cover the five runs.
Raw output: [`docs/benchmarks/2026-12-10-linux.txt`](docs/benchmarks/2026-12-10-linux.txt).

| | p50 | p95 | p99 |
|---|---|---|---|
| Cedar decision, seven example policies² | 3.4 µs | 7.2–7.3 µs | 18–19 µs |
| Tool call, direct to the fake server | 76–78 µs | 139–145 µs | 352–358 µs |
| Same call through the firewall, no policies | 143–148 µs | 263–273 µs | 574–589 µs |
| Same call through the firewall, example policies | 161–165 µs | 274–287 µs | 590–625 µs |
| Same, plus the session budget (Redis in another container)¹ | 511–514 µs | 641–645 µs | 954–980 µs |
| Policies plus taint tracking, memory store³ | 187–195 µs | 322–343 µs | 697–801 µs |
| Policies, budget and taint tracking, both in Redis³ | 1.09 ms | 1.33–1.36 ms | 1.62–1.67 ms |

The project target is a **p95 under 10 ms** for decisions that need no human approval. The policy
decision itself has a p95 of about 7 µs. A whole call through the firewall has a p95 of about
0.28 ms, against 0.14 ms direct. Almost all of the difference comes from the extra JSON-RPC hop,
not from Cedar. These numbers leave out network latency between agent, firewall and tools, which
real deployments add.

¹ Three runs of 20,000 calls, with Redis 8.12 in a separate container on the same Docker network.
The two Redis round trips per call (read usage before the decision, consume after) add about
0.37 ms. Raw output: [`docs/benchmarks/2026-12-10-linux-budget.txt`](docs/benchmarks/2026-12-10-linux-budget.txt).
With Redis on another host, add that network's round-trip time twice. Calls that wait for a human are
not included: their latency is the human's.

² Re-measured with seven policies: [`docs/benchmarks/2026-12-10-linux-policy-7.txt`](docs/benchmarks/2026-12-10-linux-policy-7.txt).
The benchmark call carries no taint context, so the two taint policies stop at their first condition.

³ Three runs of 20,000 calls to an untrusted tool, so each call both checks its arguments and
records its output. The full stack makes five Redis round trips per call. Raw output:
[`docs/benchmarks/2026-12-10-linux-taint.txt`](docs/benchmarks/2026-12-10-linux-taint.txt).

Percentiles cannot be measured on Windows: Go's monotonic clock there advances in ~0.5 ms steps. The
benchmarks detect this and report only the mean.

```sh
docker run --rm -v "$PWD:/src" -w /src golang:1.27 \
  go test -run '^$' -bench . -benchtime 3s -count 5 ./internal/policy/ ./internal/proxy/ ./internal/pipeline/
```

## Architecture decisions

- [0001 An MCP proxy, not an SDK inside the agent](docs/adr/0001-proxy-not-sdk.md)
- [0002 Fail closed](docs/adr/0002-fail-closed.md)
- [0003 The proxy only exposes tools](docs/adr/0003-tools-only.md)
- [0004 A block is a tool result, not a protocol error](docs/adr/0004-block-as-tool-result.md)
- [0005 Cedar as the policy language](docs/adr/0005-cedar.md)
- [0006 How a tool call becomes a Cedar request](docs/adr/0006-policy-model.md)
- [0007 Asynchronous audit, with counted loss](docs/adr/0007-async-audit.md)
- [0008 Session identity](docs/adr/0008-session-identity.md)
- [0009 Per-session budget in Redis](docs/adr/0009-session-budget.md)
- [0010 Human approval (CLI and Slack)](docs/adr/0010-human-approval.md)
- [0011 Taint tracking by fingerprints](docs/adr/0011-taint-tracking.md)
- [0012 A scripted agent for the red team suite](docs/adr/0012-red-team-scripted-agent.md)
- [0013 The policy playground runs Cedar in the browser](docs/adr/0013-playground-cedar-wasm.md)

## Known limitations

- Only tools are forwarded; resources and prompts are not ([ADR 0003](docs/adr/0003-tools-only.md)).
- Changes to an upstream's tool list are only seen after a restart.
- Policies see the text of the arguments, not their real effect: a public domain that resolves to an
  internal IP passes the SSRF policy (see the comment in `04-fetch-no-internal-network.cedar`).
- The audit trail can lose records if Postgres is down long enough to fill the buffer. The loss is
  counted and can be alerted on, but not prevented ([ADR 0007](docs/adr/0007-async-audit.md)).
- A client that sets its own `X-Agent-Session` can rotate ids to get a fresh budget. The budget
  stops runaway agent loops behind a trusted host, not a hostile client ([ADR 0008](docs/adr/0008-session-identity.md)).
- Pending approvals live in memory: they are lost (and denied) on restart and are not shared
  between replicas ([ADR 0010](docs/adr/0010-human-approval.md)).
- Slack approval has been tested only against a fake Slack API.
- Budget costs are estimates you configure per tool, not measured spend.
- Taint tracking catches copied values and copied text, not paraphrase, values the model rebuilds
  from pieces ("atacante at evil dot com"), or anything it transforms. See
  [ADR 0011](docs/adr/0011-taint-tracking.md); the red team's known misses (a05, a11, a17, a21)
  show what gets through.
- The red team agent is scripted: how often a real language model obeys an injection has not been
  measured ([ADR 0012](docs/adr/0012-red-team-scripted-agent.md)).
