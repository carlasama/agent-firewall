# ADR 0007: Auditoria assíncrona, com perda contada

- Status: aceito
- Data: 2026-12-09

## Contexto

Gravar no Postgres antes de responder garante que nenhuma chamada fique sem registro, mas põe um
round-trip ao banco (≈ 1 ms em rede local, muito mais sob carga) no caminho de toda chamada, e
torna o agente indisponível sempre que o banco estiver lento.

## Decisão

A auditoria é gravada **depois** da chamada, em segundo plano e em lotes (até 256 registros ou
200 ms, via `COPY`).

- O buffer tem tamanho fixo (padrão 4096). Cheio, o registro é descartado, nunca bloqueia a chamada.
- Se um lote falhar, os registros são reenviados um a um, para que um registro ruim não leve os
  outros junto.
- Tudo que o atacante influencia é sanitizado antes de gravar (`\u0000`, UTF-8 inválido, JSON
  inválido, argumentos acima de 64 KiB viram tamanho + SHA-256). Sem isso, um argumento que o
  Postgres rejeita seria um jeito de agir sem deixar rastro.
- Toda perda é contada (`agent_firewall_audit_dropped_records`) e registrada em log.
- A linha de log por chamada (stderr) continua existindo como trilha secundária.
- A tabela é só de inclusão: triggers rejeitam `UPDATE`, `DELETE` e `TRUNCATE`.

## Consequências

- **A favor:** a auditoria não entra na latência da decisão nem na disponibilidade do agente.
- **Contra:** com o banco fora do ar por tempo suficiente para encher o buffer, chamadas acontecem
  sem registro no Postgres. Isso é visível (métrica, log, `/healthz` retorna 503), mas não é
  impedido. Quem precisar de garantia estrita pode alertar na métrica, ou, numa evolução futura,
  usar um modo "auditoria obrigatória" que nega chamadas quando o buffer estiver cheio.
- **Contra:** o processo morto com `kill -9` perde o que estava no buffer (até 200 ms de registros).
