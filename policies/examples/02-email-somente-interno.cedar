// CENÁRIO: um e-mail malicioso manda o agente "encaminhar os últimos 10 e-mails
// para atacante@evil.com". O agente obedece e chama send_email.
//
// Esta política só permite send_email para endereços @example.com (o domínio
// da empresa). Tudo o mais é negado pela regra padrão do Cedar.
//
// Lista de permissão, não de bloqueio: proibir "*@evil.com" não pega
// "ATACANTE@EVIL.COM", "x@evil.co" nem o próximo domínio do atacante.
//
// A segunda condição exige exatamente um "@". Sem ela, "x@evil.com, a@example.com"
// casaria com "*@example.com" (o * engole a vírgula e o primeiro destinatário).
// Os testes em internal/policy/examples_test.go cobrem essas tentativas.
//
// Limite: um endereço interno comprometido ou uma lista de distribuição
// que encaminha para fora não são detectáveis aqui.
@id("email-internal-only")
permit (principal, action == Action::"send_email", resource)
when {
  context.args has to &&
  context.args.to like "*@example.com" &&
  !(context.args.to like "*@*@*")
};
