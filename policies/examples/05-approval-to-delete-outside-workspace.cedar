// SCENARIO: the user sometimes really does need to delete something outside the
// workspace, but that must not happen just because the model decided to.
//
// A forbid with @approval("required") does not deny outright: the firewall asks
// a human (Slack or CLI, phase 3). If nobody answers in time, the call is
// denied.
//
// How it combines with 03: inside the workspace, 03 permits and this one does
// not apply. Outside it, this one asks for approval. A workspace path with ".."
// is not permitted by 03 and does not trigger this one either, so it falls to
// the default deny.
//
// Until phase 3 exists, "needs approval" is treated as deny.
@id("delete-outside-workspace-needs-approval")
@approval("required")
@reason("deleting outside the workspace needs a human to approve")
forbid (principal, action == Action::"delete_file", resource)
when {
  context.args has path &&
  !(context.args.path like "/home/user/workspace/*")
};
