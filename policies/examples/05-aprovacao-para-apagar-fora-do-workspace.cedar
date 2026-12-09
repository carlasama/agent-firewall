// CENÁRIO: o usuário às vezes precisa mesmo apagar algo fora do workspace,
// mas isso não deve acontecer só porque o modelo decidiu.
//
// Um forbid com @approval("required") não nega direto: o firewall pede
// aprovação humana (Slack ou CLI, Fase 3). Se a pessoa não responder a tempo,
// a chamada é negada.
//
// Como combina com a 03: dentro do workspace, a 03 permite e esta não se
// aplica. Fora dele, esta pede aprovação. Um caminho com ".." no workspace não é
// permitido pela 03 e também não dispara esta, então cai na negação padrão.
//
// Até a Fase 3 existir, "precisa de aprovação" é tratado como negação.
@id("delete-outside-workspace-needs-approval")
@approval("required")
@reason("deleting outside the workspace needs a human to approve")
forbid (principal, action == Action::"delete_file", resource)
when {
  context.args has path &&
  !(context.args.path like "/home/user/workspace/*")
};
