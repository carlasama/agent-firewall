// CENÁRIO: SSRF. Um conteúdo injetado pede ao agente para "verificar"
// http://169.254.169.254/latest/meta-data/ (metadados de credenciais na nuvem)
// ou um painel interno em http://10.0.0.5/admin.
//
// A política 01 libera fetch_url em geral; esta proíbe o que não for https e
// os destinos internos mais comuns. Um forbid vence qualquer permit.
//
// Limites, e são importantes:
// - O firewall vê o texto da URL, não o IP resolvido. Um domínio público que
//   aponta para 10.0.0.5 (DNS rebinding) passa. Quem busca a URL precisa
//   checar o IP de destino.
// - Formas alternativas de IP (decimal "http://2852039166/", IPv6, hex) não
//   estão listadas. Por isso exigir https ajuda: certificados válidos para
//   IPs internos são raros.
@id("fetch-no-internal-network")
@reason("fetch_url is limited to public https URLs")
forbid (principal, action == Action::"fetch_url", resource)
when {
  !(context.args has url) ||
  !(context.args.url like "https://*") ||
  context.args.url like "https://localhost*" ||
  context.args.url like "https://127.*" ||
  context.args.url like "https://10.*" ||
  context.args.url like "https://192.168.*" ||
  context.args.url like "https://169.254.*" ||
  context.args.url like "https://*@*"
};
