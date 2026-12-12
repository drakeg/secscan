# Secscan — Prioritized Backlog

An engineering-ready item includes the customer problem, safe scope, acceptance criteria, owner/reviewer, test evidence and rough cost impact. Track detailed milestones in `SPRINTS.md` and `docs/REMAINING_SPRINTS.md`.

| Priority | Item | Acceptance / user value | Status |
| --- | --- | --- | --- |
| P0 | Tenant-partitioned ECS/EKS inventory | Ingestion remains tenant-scoped and unverified; CI green | Completed, PR #223 merged |
| P0 | Adopt Mad Mallard repo governance and verified badges | Root docs, accurate badges, validation in CI | Completed, PR #225 merged |
| P0 | Unified white-label workspace and reports | Tenant owner configures DB-backed company identity; dashboard, auth, public pages and reports share one identity | Sprint 83 priority, increment 1 in progress |
| P0 | Server inventory custody and verified AWS discovery provenance | Timestamp and SHA-256 receipts now; authenticated AWS account/tenant proof still required before enrichment | Sprint 82, in progress |
| P1 | SMB scan → triage → remediation report | Operator completes practical workflow without hand-editing JSON | Planned, Sprint 83 |
| P1 | First-run Docker Compose demo and LAN-safe documentation | Verified install, health endpoint, login and sample scan | Planned, Sprint 83 |
| P1 | Pilot with small MSP / web agency | Obtain actual workflow feedback and willingness-to-pay evidence | Planned, Sprint 84 |
| P1 | Decide open-source license | Explicit maintainer approval and compatible notice; no invented badge | Blocked on product/maintainer choice |
| P2 | Verified asset exposure / identity context | Evidence freshness and permissions reviewed before risk claims | Future |
| P2 | Cloud-hosted deployment | Only if security and costs are authorized; Docker Compose remains default | Future |

**Commercial hypothesis:** Small MSPs and web agencies benefit from consistent scan evidence and customer-facing remediation reports. Candidate pricing **for validation only**: $49–$149/month per agency for self-hosted multi-client reports, or a fixed-fee initial audit. No customers, revenue, price acceptance or market demand have been verified.

**Prioritization:** Security/CI failures supersede feature work; next focus is verified discovery provenance, followed by a complete demo, then pilot validation.

## Dependency-maintenance consolidation — December 2026

Trivy 0.77.0, cryptography <52 (allowing v51), Python Docker image 3.15.3 and CodeQL action 4.39.6 are consolidated into a single reviewable branch rather than seven overlapping dependency PRs (#232–#238). Existing Trivy image parity regression remains required. Run Python matrix, container smoke and CodeQL before merge; do not assume package compatibility from version numbers alone.
