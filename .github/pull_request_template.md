## Engineering change summary
Describe the behavior, threat boundaries, and tests without quoting secrets, client data, or raw logs.

## Mandatory human review checklist
- [ ] Human reviewer inspected every source/configuration change and model-generated patch.
- [ ] No production/client data, PII, secrets, .env files, private keys, or internal infrastructure are included in the diff or screenshots.
- [ ] Third-party dependencies are verified (official package, publisher, version, license, advisories, transitive dependencies).
- [ ] Pre-commit and CI security scans passed; any exceptions have independently reviewed risk records.
- [ ] Security controls, least privilege, authorization, tenant boundaries, and input/output encoding reviewed.
- [ ] Tests include negative cases and adversarial inputs; no tool permissions widened silently.
- [ ] No production credentials, deployment workflow, or production environment changes are introduced.
- [ ] Provider privacy/retention and contractual safeguards have been approved before transmitting confidential data.

**Release decision:** NO-GO until the checklist is complete and any required branch rule approvals exist.
