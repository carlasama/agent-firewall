# ADR 0006: Como uma chamada vira uma requisição Cedar

- Status: aceito
- Data: 2026-12-09

## Decisão

```
principal  Session::"<id da sessão>"
action     Action::"<ferramenta>"         in Action::"class:<classe>" para cada classe do YAML
resource   Tool::"<upstream>/<ferramenta>" in Upstream::"<upstream>"
context    { tool, upstream, args }
```

- **Ação = ferramenta.** As classes do `firewall.yaml` (`untrusted_source`, `sensitive`) viram grupos de
  ação, então uma política pode dizer `action in Action::"class:sensitive"` sem listar nomes.
- **Recurso = ferramenta num upstream.** Dois servidores com uma ferramenta de mesmo nome são
  distinguíveis com `resource in Upstream::"..."`.
- **Argumentos em `context.args`**, convertidos de JSON: inteiro → Long, número com até 4 casas →
  decimal, outros números → String, lista → Set, objeto → Record, `null` → chave omitida (use `has`).
  Profundidade máxima 16 e no máximo 10.000 valores, porque os argumentos vêm do modelo.

Duas regras do firewall por cima do Cedar:

1. **Erro de avaliação nega.** `cedar.Authorize` pula uma política que dá erro. Um `forbid` que
   acessa `context.args.to` como texto, recebendo uma lista, deixaria de proteger sem aviso. O
   firewall nega a chamada e registra o erro.
2. **`@approval("required")` num forbid** pede aprovação humana em vez de negar, desde que todos os
   forbids que casaram tenham essa anotação. Um forbid comum junto com um de aprovação é negação.
   Até existir um aprovador (Fase 3), pedir aprovação é negar.

Anotações lidas: `@id` (nome estável em logs, auditoria e na mensagem de bloqueio), `@reason`
(motivo mostrado ao agente) e `@approval`.

## Consequências

- **Contra:** como erro nega, uma política mal escrita (sem `has` antes de ler um argumento opcional)
  bloqueia chamadas legítimas. É o lado certo do erro, mas aparece como falso positivo. O teste
  `TestExamplePolicies` é o modelo para testar políticas antes de publicar.
- **Contra:** `@reason` vai para o modelo e portanto para quem controla o conteúdo da conversa.
  Escreva motivos que descrevam a regra, não detalhes internos.
