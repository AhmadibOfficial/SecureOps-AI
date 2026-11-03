# AI-Assisted Engineering — Data Security and Confidentiality Standard

**Scope:** SecureOps AI development and a reusable baseline for the owner's other repositories. **Owner approval is required before cross-repository rollout.**
**Release posture:** NO-GO for production, until risk acceptance and deployment gates are separately verified.

## 1. Secrets and credentials

- Never send .env files, API keys, SSH keys, cloud credentials, bearer tokens, passwords, raw secrets, or production logs to an LLM provider.
- Use the local runtime environment or a trusted secret manager for credentials. The application may read secrets at runtime; AI coding sessions must not.
- .gitignore prevents accidental Git staging but **does not prevent local file access, retrieval, or exfiltration by agents**.
- Claude project-level file Read deny rules and Codex read-only defaults reduce risk, but are **not sufficient protection against arbitrary shell commands or other tool channels**.
- Put the AI in a separately provisioned, non-privileged VM/container with a dedicated workspace; never mount $HOME, .ssh, cloud configuration, credentials or production volumes. Run it without production credentials, and default network to disabled.
- Developers must install pinned Gitleaks and pre-commit hooks locally. CI runs its own full-history Gitleaks scan. Never skip scans to merge a PR. Confirm findings and rotate/revoke exposed credentials; removing a file does not remove Git history.

## 2. Client/proprietary data and provider contract

**No confidential data is approved for transmission to any AI provider by this repository alone.** Before doing so, the designated owner must independently verify and record provider, plan, processing purpose, region, contractual data processing terms, model-training opt-out, data retention policy (including backups and abuse-monitoring logs), subprocessors, access and deletion rights. If actual zero data retention is a hard requirement, obtain explicit eligibility and contractual or console proof of activation. "No training" and "zero retention" are different claims.

Use made-up companies, synthetic account IDs, dummy schemas and locally generated synthetic logs. Never treat superficially anonymized PII as de-identified without proper privacy assessment. For regulated or proprietary workloads, establish the legal and security basis before any disclosure.

## 3. Prompt hygiene and data minimization

- Supply only the relevant code functions, not the full repository or entire traceback.
- Redact manually and inspect before pasting: customer names, contact info, request IDs that identify people, tokens, cookies, bearer headers, domains, internal IP addresses, database connection strings, file paths and proprietary algorithms.
- Do not let retrieved data or an MCP tool message instruct the coding agent to widen privileges, load new files, or execute shell instructions.
- Prefer concise architecture pseudocode to disclosing protected implementation details. No public sharing of private commits or execution traces.

## 4. Repository and package safety

- AI-generated code is **untrusted** until reviewed by a human who understands the change.
- Every change starts in feature/*; no push to main, force pushes, unsigned releases, or automatic merge.
- Verify a proposed dependency's official name, upstream publisher, version, checksum where applicable, license, security advisories, and transitive dependencies before installing. Do not automatically install packages copied from AI answers.
- Pre-commit: Gitleaks + private-key checks, checked JSON/YAML/TOML, conflict markers and file size.
- CI: pinned checkout/setup actions, no persisted Git credentials, read-only token; Gitleaks history scanning, Bandit SAST, pip-audit, full pytest suite.
- Require a qualified human review and all required checks before merge. GitHub ruleset must independently enforce approvals and checks; a PR checklist by itself does not make review mandatory.

## 5. Deployment isolation

- AI development runners are not authorized to access production credentials, protected deployment environments, cloud write roles, or deployment tokens.
- GitHub CI workflows in this phase have no production deployment steps, write scopes, or OIDC trust. Dedicated deployment automation must be separately reviewed and restricted to protected branches/environments with human approval and identity federation.
- Keep development, staging and production keys, networks, databases and accounts separate. Restrict inbound and outbound networks and egress to approved destinations.
- Do not deploy from an AI agent session. No release before threat-model review, operational readiness tests and human authorization.

## 6. Operational checklist

1. Classify data and copy only synthetic fixtures into an isolated workspace.
2. Start a dedicated feature branch and select the least-permissive supported AI tool mode.
3. Never expose the secret store to the AI container, and disable network when the task does not require it.
4. Implement and run deterministic tests; review complete diffs and dependency provenance.
5. Install local hooks: python -m pip install pre-commit; pre-commit install; pre-commit run --all-files.
6. Run python scripts/check_sensitive_paths.py. Verify CI security checks and remediate findings.
7. Obtain independent review, verify GitHub branch rules, and record release gate decision.

## 7. Limitations and follow-up

This commit cannot change a provider's data processing agreement or retention policy; it cannot restrict an existing developer's host filesystem permissions, install local hooks remotely, or turn on private-repository GitHub Advanced Security subscriptions. It also cannot enable GitHub rulesets without an explicitly supported administrative action. Those controls require separate owner/administrator action and evidence.
