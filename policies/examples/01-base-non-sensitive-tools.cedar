// SCENARIO: the starting point.
//
// Cedar denies anything no policy permits. This policy allows every tool that
// is NOT in the "sensitive" class of firewall.yaml (in the example: read_email
// and fetch_url). Sensitive tools (send_email, delete_file) only pass when
// another policy explicitly permits them; see 02 and 03.
//
// Why by class and not by name: a new tool someone adds upstream and forgets to
// classify lands here and is allowed. If you prefer the opposite (new tool =
// blocked until someone decides), use an explicit list instead:
//   permit(principal, action in [Action::"read_email", Action::"fetch_url"], resource);
@id("base-non-sensitive")
permit (principal, action, resource)
unless { action in Action::"class:sensitive" };
