# SEC-005 — Controlled signing-key rotation

ControlledKeyRotation offers compare-and-swap revision ordering, independent SHA-256 public-JWKS fingerprint checking, and atomic key-map installation in one process. An external operator must independently verify the source and fingerprint before calling it. No public administrative endpoint exists.

Plan: approve and add replacement public signing key alongside current key; validate overlap; wait out signed-token maximum lifetime plus skew; explicitly approve retirement; then remove old key. A rejected bundle, nonsequential generation or unapproved removal leaves the previous trust map in place.

Limitations: controller revisions are in process memory and are NOT synchronized or persisted across replicas. No unapproved live identity-provider discovery, JWKS fetching, production identity, or private key handling is enabled. Multi-replica rotation needs an approved control plane, authenticated distribution, version persistence and operations runbook. Independent human review and release authorization remain required.
