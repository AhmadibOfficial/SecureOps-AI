# SecureOps AI — autonomous engineering operating rules

The source of truth is `engineering/tasks.json`. Resolve the next milestone based on verified repository code, pull requests and CI evidence. Never mark a milestone complete solely because a commit or PR exists.

## Autonomous engineering loop

1. Inspect `main`, open PRs, CI results and the task tracker before coding.
2. Select the highest-priority unblocked engineering task with measurable acceptance conditions.
3. Work only on a dedicated feature branch; use synthetic fixtures, no client or host-secret access.
4. Implement code and failing-before / passing-after regression tests; run relevant checks. Avoid introducing dependencies without provenance review.
5. Open or update a **draft** PR with tested behavior, CI links, risks and next steps.
6. Record only verified gates in tracker. A separate human must review changes and authorize the merge.
7. Stop on credential, provider agreement, cost, live-data, production environment, or security-exception decisions. Advance an independent engineering task rather than bypassing the gate.

## Repository-managed recurring assurance

The read-only CI workflow is configured to run daily after these changes reach the default branch. GitHub scheduled workflow executions test existing code; **they do not autonomously write features or approve merges**. Dedicated agent execution requires a separately authorized environment and task capacity.

## Architectural release principles

- Private repository; no public exposure of proprietary source.
- Black, white and grayscale interface.
- Strict tenant/user boundary and bounded tool allowlist.
- No unreviewed automatic merge or deployment.
- Production release blocked until separate identity, data safety, operational and governance controls pass.
