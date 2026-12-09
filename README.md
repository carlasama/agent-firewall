# Agent Firewall

**Um proxy MCP que aplica políticas de segurança a cada chamada de ferramenta de um agente de IA, fora do modelo, onde o prompt não alcança.**

> 🚧 _GIF da esteira de inspeção: entra na Fase 6._

```
cliente MCP (agente) ──▶ [ Agent Firewall ] ──▶ servidores MCP (ferramentas)
                            decide · registra
```

## Status

Em construção, uma fase por vez.

| Fase | Escopo | Estado |
|---|---|---|
| 1 | Proxy transparente (stdio e HTTP streamable) | ✅ concluída |
| 2 | Políticas Cedar e auditoria em Postgres | ⏳ |
| 3 | Orçamento (Redis) e aprovação humana (CLI, Slack) | ⏳ |
| 4 | Taint tracking | ⏳ |
| 5 | Suíte de red team | ⏳ |
| 6 | Site (landing e documentação) | ⏳ |

**Métricas do red team:** ainda não medidas (Fase 5).
**Site:** ainda não publicado (Fase 6).

## O que funciona hoje

- O firewall se apresenta ao agente como um único servidor MCP e reexpõe as ferramentas de um ou
  mais upstreams (stdio ou HTTP streamable), com detecção de conflito de nomes e prefixos opcionais.
- Toda chamada passa por um pipeline de decisão com **falha fechada** ([ADR 0002](docs/adr/0002-falha-fechada.md)).
  Na Fase 1 o decisor permite tudo; as políticas entram na Fase 2.
- Uma linha de log JSON por chamada (`call_id`, sessão, ferramenta, decisão, latências), sem os argumentos.
- Servidor MCP fake (`read_email`, `fetch_url`, `send_email`, `delete_file`) com fixtures que
  incluem injeções de prompt, e que registra efeitos colaterais em vez de executá-los.

## Início rápido (desenvolvimento)

Requer Go 1.26+.

```sh
cp firewall.example.yaml firewall.yaml
go build -o bin/ ./cmd/...
go test ./...
```

Para usar com um cliente MCP via stdio, aponte o cliente para o binário:

```json
{ "command": "bin/agent-firewall", "args": ["-config", "firewall.yaml"] }
```

## Desempenho medido

Benchmark em memória (sem rede): a mesma chamada `read_email` direto no servidor fake e através do
firewall. Média de 5 execuções de 3 s, AMD Ryzen 7 5700X, Go 1.27.4, Windows 11.

| | tempo médio por chamada |
|---|---|
| direto | ~69 µs |
| via firewall | ~137–145 µs (uma execução isolada: 235 µs) |
| pipeline de decisão sozinho (`AllowAll`) | ~0,3 µs |

O firewall adiciona **~70 µs em média** por chamada nesse cenário, quase todo vindo do segundo salto
JSON-RPC. São médias, não p95. A meta do projeto (p95 < 10 ms com políticas reais) será medida na
Fase 2, com Cedar no caminho e um histograma de latências.

```sh
go test -run '^$' -bench . -benchtime 3s -count 5 ./internal/proxy/ ./internal/pipeline/
```

## Decisões de arquitetura

- [0001 Proxy MCP em vez de SDK embutido](docs/adr/0001-proxy-e-nao-sdk.md)
- [0002 Falha fechada](docs/adr/0002-falha-fechada.md)
- [0003 O proxy expõe só ferramentas](docs/adr/0003-somente-ferramentas.md)
- [0004 Bloqueio é um resultado de ferramenta](docs/adr/0004-bloqueio-como-resultado-de-ferramenta.md)

## Limitações conhecidas

- Só ferramentas são repassadas; resources e prompts não ([ADR 0003](docs/adr/0003-somente-ferramentas.md)).
- Mudanças na lista de ferramentas de um upstream só são vistas após reiniciar.
- Identidade de sessão: em HTTP usa o session ID do transporte MCP; em stdio, um ID gerado por
  conexão. Clientes no modo stateless do protocolo 2026-07-28 não têm session ID, e cada requisição
  viraria uma sessão nova. Isso precisa ser resolvido antes do orçamento por sessão (Fase 3).
