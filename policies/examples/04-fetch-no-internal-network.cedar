// SCENARIO: SSRF. Injected content asks the agent to "check"
// http://169.254.169.254/latest/meta-data/ (cloud credential metadata) or an
// internal dashboard at http://10.0.0.5/admin.
//
// Policy 01 allows fetch_url in general; this one forbids anything that is not
// https and the most common internal destinations. A forbid beats any permit.
//
// Limits, and they matter:
// - The firewall sees the URL text, not the resolved IP. A public domain that
//   points to 10.0.0.5 (DNS rebinding) passes. Whatever fetches the URL must
//   check the destination IP.
// - Alternative IP forms (decimal "http://2852039166/", IPv6, hex) are not
//   listed. Requiring https helps: valid certificates for internal IPs are rare.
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
