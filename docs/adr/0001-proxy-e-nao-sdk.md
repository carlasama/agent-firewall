# ADR 0001: Proxy MCP em vez de SDK embutido no agente

- Status: aceito
- Data: 2026-12-09

## Contexto

Há dois lugares onde colocar as regras de segurança de um agente:

1. **Dentro do processo do agente**, como uma biblioteca que envolve as chamadas de ferramenta.
2. **Fora dele**, como um processo intermediário pelo qual as chamadas precisam passar.

A ameaça principal é a injeção de prompt indireta: conteúdo vindo de uma ferramenta convence o
modelo a fazer outra coisa. Nesse cenário, o código do agente faz o que o modelo pede.

## Decisão

O Agent Firewall é um proxy MCP. O agente se conecta a ele como se fosse um servidor MCP qualquer,
e ele se conecta aos servidores reais. As credenciais dos servidores upstream ficam com o firewall,
não com o agente.

## Consequências

- **A favor:** a regra vale para qualquer agente que fale MCP, em qualquer linguagem e framework.
  Não existe um "esqueci de envolver esta chamada". O agente não consegue desligar o firewall
  porque não o carrega.
- **A favor:** um único lugar para política, auditoria e métricas.
- **Contra:** um salto de rede a mais. Medimos o custo (veja o README) e o mantemos abaixo da meta.
- **Contra:** o firewall só vê o que passa por MCP. Uma ferramenta que o agente chama diretamente,
  fora do MCP, não é protegida. O modelo de ameaças documenta isso.
- **Contra:** o firewall precisa acompanhar o protocolo MCP. Usamos o SDK oficial em Go para isso.
