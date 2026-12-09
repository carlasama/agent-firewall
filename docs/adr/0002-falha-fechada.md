# ADR 0002: Falha fechada

- Status: aceito
- Data: 2026-12-09

## Contexto

Entre receber uma chamada e repassá-la, o firewall depende de partes que podem falhar: o motor de
políticas, o Redis (orçamento), o aprovador humano. Quando uma delas falha, há duas saídas:
liberar a chamada (falha aberta) ou bloquear (falha fechada).

## Decisão

Falha fechada, sem exceção configurável. O pacote `pipeline` concentra essa regra num lugar só.
O executor upstream **não é chamado** quando:

- o decisor retorna erro, mesmo que também retorne `Allow`;
- o decisor entra em pânico;
- o decisor retorna uma decisão desconhecida ou vazia;
- a decisão é "pedir aprovação" e não há aprovador configurado;
- o contexto da requisição já foi cancelado.

Cada caso tem um teste em `internal/pipeline/pipeline_test.go` (`TestFailClosed`), além de testes de
integração no proxy que confirmam que o servidor fake não registrou efeito colateral.

## Consequências

- **A favor:** uma falha de infraestrutura nunca vira um buraco de segurança.
- **Contra:** uma falha de infraestrutura vira indisponibilidade do agente. Isso é deliberado: o
  agente recebe uma mensagem de bloqueio legível e pode avisar o usuário. Métricas e logs (nível
  `warn`) tornam o problema visível.
- O resultado de uma ferramenta que **já rodou** é entregue mesmo se um observador posterior
  (ex.: o taint tracking) falhar. Reter o resultado não desfaria a ação; registramos a falha em log.
