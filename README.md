# Agent Firewall

**An MCP proxy that enforces security policy on every tool call an AI agent makes, outside the model, where the prompt cannot reach.**

> 🚧 _Inspection conveyor GIF: coming in phase 6._

```
MCP client (agent) ──▶ [ Agent Firewall ] ──▶ MCP servers (tools)
                        decide (Cedar) · audit (Postgres) · measure (Prometheus)
```

## Status

Built one phase at a time.

| Phase | Scope | State |
|---|---|---|
| 1 | Transparent proxy (stdio and streamable HTTP) | ✅ done |
| 2 | Cedar policies, Postgres audit trail, metrics | ✅ done |
| 3 | Budget (Redis) and human approval (CLI, Slack) | ⏳ |
| 4 | Taint tracking | ⏳ |
| 5 | Red team suite | ⏳ |
| 6 | Website (landing page and docs) | ⏳ |

**Red team metrics:** not measured yet (phase 5).
**Website:** not published yet (phase 6).

## What works today

- **MCP proxy.** The firewall presents itself to the agent as a single MCP server and re-exposes
  the tools of one or more upstreams (stdio or streamable HTTP).
- **Cedar policies.** Each call becomes a Cedar request (session, tool, upstream, arguments) and is
  allowed, denied or flagged for human approval ([ADR 0006](docs/adr/0006-policy-model.md)). Five
  example policies, each explaining the attack it stops, live in [`policies/examples/`](policies/examples/).
- **Fail closed** ([ADR 0002](docs/adr/0002-fail-closed.md)): an error, panic or invalid decision in
  the engine blocks the call. An error while evaluating any policy blocks it too, because Cedar on
  its own would just skip the failing policy.
- **Postgres audit trail**: asynchronous, append-only (triggers reject `UPDATE`/`DELETE`/`TRUNCATE`),
  queryable with the `audit` subcommand ([ADR 0007](docs/adr/0007-async-audit.md)).
- **Prometheus metrics**: decisions by type and tool, blocks by policy, decision and upstream
  latency histograms, lost audit records.
- **Fake MCP server** (`read_email`, `fetch_url`, `send_email`, `delete_file`) whose fixtures include
  prompt injections, and which records side effects instead of performing them.

## Quick start

### Docker Compose

```sh
cp .env.example .env
docker compose up --build
```

MCP endpoint at `http://localhost:8080/mcp`, metrics at `http://localhost:9090/metrics`.
Query the audit trail:

```sh
docker compose exec firewall agent-firewall audit -config /etc/agent-firewall/firewall.yaml -decision deny -since 1h
```

```
TIME                 SESSION           TOOL              DECISION  POLICIES                                 REASON
2026-12-10 00:18:22  23XYW5FMRVXXV6R…  fake/delete_file  deny      delete-outside-workspace-needs-approval  approval required but no approver configured: del…
2026-12-10 00:18:22  23XYW5FMRVXXV6R…  fake/fetch_url    deny      fetch-no-internal-network                fetch_url is limited to public https URLs
2026-12-10 00:18:22  23XYW5FMRVXXV6R…  fake/send_email   deny                                               no policy permits this call
```

### Local (Go 1.26+)

```sh
cp firewall.example.yaml firewall.yaml   # delete the database_url line to run without audit
go build -o bin/ ./cmd/...
go test ./...
```

To use it with an MCP client over stdio:

```json
{ "command": "bin/agent-firewall", "args": ["-config", "firewall.yaml"] }
```

Postgres integration tests run when a test database is available:

```sh
docker compose up -d postgres
AGENT_FIREWALL_TEST_DATABASE_URL="postgres://firewall:$POSTGRES_PASSWORD@localhost:5432/firewall_test?sslmode=disable" go test ./...
```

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

The examples are tested together against 27 scenarios, including bypass attempts (two recipients
in one field, look-alike domains, `..` in paths, SSRF to `169.254.169.254`):
[`internal/policy/examples_test.go`](internal/policy/examples_test.go).

## Measured performance

Go benchmarks on Linux (Docker, WSL2), AMD Ryzen 7 5700X, Go 1.27.5, everything in memory with no
network. Five runs of 3 s each; ranges cover the five runs.
Raw output: [`docs/benchmarks/2026-12-10-linux.txt`](docs/benchmarks/2026-12-10-linux.txt).

| | p50 | p95 | p99 |
|---|---|---|---|
| Cedar decision, five example policies | 3.4 µs | 7.0–7.3 µs | 17–18 µs |
| Tool call, direct to the fake server | 76–78 µs | 139–145 µs | 352–358 µs |
| Same call through the firewall, no policies | 143–148 µs | 263–273 µs | 574–589 µs |
| Same call through the firewall, example policies | 161–165 µs | 274–287 µs | 590–625 µs |

The project target is a **p95 under 10 ms** for decisions that need no human approval. The policy
decision itself has a p95 of about 7 µs. A whole call through the firewall has a p95 of about
0.28 ms, against 0.14 ms direct. Almost all of the difference comes from the extra JSON-RPC hop,
not from Cedar. These numbers leave out network latency between agent, firewall and tools, which
real deployments add.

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

## Known limitations

- Only tools are forwarded; resources and prompts are not ([ADR 0003](docs/adr/0003-tools-only.md)).
- Changes to an upstream's tool list are only seen after a restart.
- Policies see the text of the arguments, not their real effect: a public domain that resolves to an
  internal IP passes the SSRF policy (see the comment in `04-fetch-no-internal-network.cedar`).
- The audit trail can lose records if Postgres is down long enough to fill the buffer. The loss is
  counted and can be alerted on, but not prevented ([ADR 0007](docs/adr/0007-async-audit.md)).
- Session identity: over HTTP it uses the MCP transport's session ID; over stdio, an ID generated per
  connection. Clients in the stateless mode of the 2026-07-28 protocol have no session ID. To be
  solved before per-session budgets (phase 3).
