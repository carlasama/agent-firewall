# ADR 0004: Bloqueio é um resultado de ferramenta, não um erro de protocolo

- Status: aceito
- Data: 2026-12-09

## Contexto

Quando o firewall bloqueia uma chamada, ele pode responder de duas formas:

1. um erro JSON-RPC (erro de protocolo);
2. um `CallToolResult` normal com `isError: true` e o motivo em texto.

## Decisão

Opção 2. O texto começa com `Blocked by Agent Firewall:` e inclui o motivo e as políticas que
decidiram.

## Consequências

- **A favor:** o modelo vê o motivo e pode reagir: avisar o usuário, tentar outro caminho. Muitos
  clientes tratam erro de protocolo como falha do servidor e encerram o turno ou a sessão.
- **A favor:** a suíte de red team distingue "bloqueado pelo firewall" de "falhou por outro motivo"
  pelo prefixo.
- **Contra:** o motivo chega ao modelo, e portanto a um possível atacante que controle o conteúdo
  da conversa. Por isso o motivo descreve a regra ("e-mail para domínio externo"), nunca dados
  internos. Falhas do upstream, por outro lado, viram um erro genérico com o `call_id`; o detalhe
  fica só no log.
