# Agent Firewall

**Um proxy MCP que aplica políticas de segurança a cada chamada de ferramenta de um agente de IA, fora do modelo, onde o prompt não alcança.**

> 🚧 _GIF da esteira de inspeção: entra na Fase 6._

```
cliente MCP (agente) ──▶ [ Agent Firewall ] ──▶ servidores MCP (ferramentas)
                          decide (Cedar) · audita (Postgres) · mede (Prometheus)
```

## Status

Em construção, uma fase por vez.

| Fase | Escopo | Estado |
|---|---|---|
| 1 | Proxy transparente (stdio e HTTP streamable) | ✅ concluída |
| 2 | Políticas Cedar, auditoria em Postgres, métricas | 🔶 código pronto; testes com Postgres pendentes |
| 3 | Orçamento (Redis) e aprovação humana (CLI, Slack) | ⏳ |
| 4 | Taint tracking | ⏳ |
| 5 | Suíte de red team | ⏳ |
| 6 | Site (landing e documentação) | ⏳ |

**Métricas do red team:** ainda não medidas (Fase 5).
**Site:** ainda não publicado (Fase 6).

## O que funciona hoje

- **Proxy MCP.** O firewall se apresenta ao agente como um único servidor MCP e reexpõe as
  ferramentas de um ou mais upstreams (stdio ou HTTP streamable).
- **Políticas Cedar.** Cada chamada vira uma requisição Cedar (sessão, ferramenta, upstream,
  argumentos) e é permitida, negada ou marcada para aprovação humana
  ([ADR 0006](docs/adr/0006-modelo-de-politicas.md)). Cinco políticas de exemplo, com o cenário de
  ataque explicado em cada uma, estão em [`policies/examples/`](policies/examples/).
- **Falha fechada** ([ADR 0002](docs/adr/0002-falha-fechada.md)): erro, pânico ou decisão inválida
  do motor bloqueiam a chamada. Um erro ao avaliar qualquer política também bloqueia, porque o Cedar
  sozinho apenas pularia a política com erro.
- **Auditoria no Postgres**, assíncrona, só de inclusão (triggers bloqueiam `UPDATE`/`DELETE`/`TRUNCATE`),
  consultável pelo subcomando `audit` ([ADR 0007](docs/adr/0007-auditoria-assincrona.md)).
- **Métricas Prometheus**: decisões por tipo e ferramenta, bloqueios por política, histograma de
  latência de decisão e do upstream, registros de auditoria perdidos.
- **Servidor MCP fake** (`read_email`, `fetch_url`, `send_email`, `delete_file`) com fixtures que
  incluem injeções de prompt, e que registra efeitos colaterais em vez de executá-los.

## Início rápido

### Com Docker Compose

```sh
cp .env.example .env
docker compose up --build
```

Endpoint MCP em `http://localhost:8080/mcp`, métricas em `http://localhost:9090/metrics`.
Consultar a auditoria:

```sh
docker compose exec firewall agent-firewall audit -config /etc/agent-firewall/firewall.yaml -decision deny -since 1h
```

### Local (Go 1.26+)

```sh
cp firewall.example.yaml firewall.yaml   # apague a linha database_url para rodar sem auditoria
go build -o bin/ ./cmd/...
go test ./...
```

Para usar com um cliente MCP via stdio:

```json
{ "command": "bin/agent-firewall", "args": ["-config", "firewall.yaml"] }
```

## Exemplo de política

```cedar
// Só permite e-mail para um único destinatário @example.com.
@id("email-internal-only")
permit (principal, action == Action::"send_email", resource)
when {
  context.args has to &&
  context.args.to like "*@example.com" &&
  !(context.args.to like "*@*@*")
};
```

Os exemplos são testados juntos contra 27 cenários, incluindo tentativas de burla (dois
destinatários, domínio parecido, `..` no caminho, SSRF para `169.254.169.254`):
[`internal/policy/examples_test.go`](internal/policy/examples_test.go).

## Desempenho medido

Médias de benchmarks Go (`ns/op`), AMD Ryzen 7 5700X, Go 1.27.4, Windows 11, tudo em memória:

| | tempo médio |
|---|---|
| decisão Cedar com as 5 políticas de exemplo | ~4–6 µs |
| chamada direta ao servidor fake | ~69 µs |
| mesma chamada através do firewall (Fase 1, sem políticas) | ~140 µs |

**p95 ainda não medido.** No Windows, o relógio monotônico do Go avança em passos de ~0,5 ms, então
percentis por chamada de operações de microssegundos não têm sentido. O benchmark detecta isso e
reporta só a média. A medição de p50/p95 vai rodar no Linux (Docker), junto com a suíte de red team.

```sh
go test -run '^$' -bench . -benchtime 3s -count 5 ./internal/...
```

## Decisões de arquitetura

- [0001 Proxy MCP em vez de SDK embutido](docs/adr/0001-proxy-e-nao-sdk.md)
- [0002 Falha fechada](docs/adr/0002-falha-fechada.md)
- [0003 O proxy expõe só ferramentas](docs/adr/0003-somente-ferramentas.md)
- [0004 Bloqueio é um resultado de ferramenta](docs/adr/0004-bloqueio-como-resultado-de-ferramenta.md)
- [0005 Cedar como linguagem de políticas](docs/adr/0005-cedar.md)
- [0006 Como uma chamada vira uma requisição Cedar](docs/adr/0006-modelo-de-politicas.md)
- [0007 Auditoria assíncrona, com perda contada](docs/adr/0007-auditoria-assincrona.md)

## Limitações conhecidas

- Só ferramentas são repassadas; resources e prompts não ([ADR 0003](docs/adr/0003-somente-ferramentas.md)).
- Mudanças na lista de ferramentas de um upstream só são vistas após reiniciar.
- As políticas veem o texto dos argumentos, não o efeito real: um domínio público que resolve para
  um IP interno passa pela política de SSRF (ver comentário em `04-fetch-sem-rede-interna.cedar`).
- A auditoria pode perder registros se o Postgres ficar fora do ar tempo suficiente para encher o
  buffer. A perda é contada e alertável, não impedida ([ADR 0007](docs/adr/0007-auditoria-assincrona.md)).
- Identidade de sessão: em HTTP usa o session ID do transporte MCP; em stdio, um ID gerado por
  conexão. Clientes no modo stateless do protocolo 2026-07-28 não têm session ID. Resolver antes do
  orçamento por sessão (Fase 3).
