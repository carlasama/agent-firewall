# ADR 0005: Cedar como linguagem de políticas

- Status: aceito
- Data: 2026-12-09

## Contexto

As regras precisam ser declarativas (revisáveis por quem não lê Go), rápidas (estão no caminho de
toda chamada) e fáceis de raciocinar quando várias se sobrepõem. As alternativas consideradas:

- **OPA/Rego:** maduro e muito expressivo, mas Rego é uma linguagem de consulta geral. É fácil
  escrever uma regra cujo resultado depende da ordem de avaliação ou de um `default` esquecido.
- **Regras próprias em YAML:** simples no começo, e depois vira uma linguagem mal especificada.
- **Cedar:** linguagem pequena, feita para autorização. Padrão negar, `forbid` sempre vence `permit`,
  sem laços nem efeitos colaterais.

## Decisão

Cedar, com a implementação oficial em Go (`cedar-go`).

## Consequências

- **A favor:** a semântica de combinação é fixa e simples de explicar. "Nada permite → nega" e
  "um forbid vence tudo" valem para qualquer conjunto de políticas.
- **A favor:** existe um build WASM oficial, então o playground do site (Fase 6) roda o mesmo motor,
  não uma imitação.
- **A favor:** uma decisão com as 5 políticas de exemplo leva ~5 µs em média (ver README).
- **Contra:** Cedar não tem expressões regulares, só `like` com `*`. Validar e-mails e URLs exige
  cuidado, como mostram os exemplos (um "@" só, sem `..`). Atributos derivados calculados pelo
  firewall (ex.: domínio do destinatário já extraído) são uma melhoria possível.
- **Contra:** `cedar-go` ainda não traz o validador de schema estável (está em `x/exp`). Erros de
  tipo só aparecem em tempo de avaliação, e por isso o ADR 0006 trata erro como negação.
