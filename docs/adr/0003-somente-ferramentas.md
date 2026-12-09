# ADR 0003: O proxy expõe só ferramentas

- Status: aceito
- Data: 2026-12-09

## Contexto

MCP tem várias capacidades além de ferramentas: resources, prompts, completions, sampling,
elicitation. Um proxy totalmente transparente repassaria tudo.

## Decisão

No MVP, o firewall reexpõe **apenas ferramentas**. Ele não declara as outras capacidades ao
agente, então não existe caminho que contorne o pipeline de decisão.

A lista de ferramentas é lida na inicialização. Se dois upstreams tiverem ferramentas com o mesmo
nome, a inicialização falha; a opção `prefix` por upstream resolve o conflito. Deixar uma ferramenta
"vencer" a outra em silêncio mandaria chamadas para o servidor errado.

## Consequências

- **A favor:** superfície pequena e auditável. Tudo que o agente pode fazer passa por um único
  handler.
- **Contra:** um cliente que dependa de resources ou prompts de um upstream não funciona através
  do firewall.
- **Contra:** se um upstream mudar sua lista de ferramentas em execução
  (`notifications/tools/list_changed`), o firewall não acompanha até reiniciar.
- Uma ferramenta upstream com schema de entrada inválido (não-objeto) impede a inicialização com
  erro claro, em vez de derrubar o processo.
