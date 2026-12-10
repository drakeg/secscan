# Secscan Sprint Plan

**Product goal:** Deliver a self-hosted, operator-friendly vulnerability assessment and evidence workflow for SMB IT teams and small managed service providers. Preserve the complete historical sequence in [docs/REMAINING_SPRINTS.md](docs/REMAINING_SPRINTS.md); this file is the concise current sprint index, not a restart.

## Completed

- Sprints 0–80: completed security scanning, CLI/API/web operations, tenant/project isolation, policy and release workflows, and extensive authentication and CI hardening. See [detailed sprint records](docs/REMAINING_SPRINTS.md).
- Sprint 81 increments 1–4: immutable ECR → ECS/EKS workload association (#218), opt-in report binding (#219), tenant-scoped report context reads (#220), persisted evidence scope checks (#221).
- Sprint 81 increment 5, **PR #223**: merged tenant-partitioned operator-provided ECS/EKS inventory ingestion; snapshots remain unverified.

## Completed — Sprint 81: Safe cloud context foundations

**Goal:** Make workload context trustworthy enough for future vulnerability report enrichment without confusing an uploaded snapshot with authenticated AWS discovery.

**Delivered:** Tenant-partitioned snapshot persistence, cross-tenant regression tests, bounded validation, and fail-closed report context reads.

**Acceptance:** Every persisted snapshot is scoped to the authenticated tenant; invalid input cannot replace valid inventory; only verified provenance may be used to modify vulnerability priority or assert deployment. CI/CodeQL green. No new paid infrastructure.

**Explicitly deferred:** Claims of internet exposure, effective IAM privilege, runtime execution, automatic cloud account ownership, paid graph services and production auto-remediation.

## Current — Sprint 82: Inventory custody and verified discovery linkage

**Goal:** Establish server-recorded custody metadata as a prerequisite for future authenticated AWS discovery; prevent operator-provided snapshots from being treated as cloud-verified.

**Increment 1:** Server-generated receive timestamp and canonical SHA-256 for each tenant/source snapshot; reject older discovery timestamps, preserve legacy records without fabricated receipts. Add API and regression tests. The receipt proves only custody by this service, **not** AWS discovery or ownership.

**Acceptance:** Evidence describes who/what/when performed discovery, remains tenant-scoped, and fails closed when stale or inaccessible. Regression tests show no cross-tenant linkage. No paid dependencies.

## Sprint 83 — White-label SMB MVP (active first increment)

**Goal:** Let an MSP deploy one integrated scanner workspace and configure its own visual identity without editing source code.

**Increment 1:** Database-backed, tenant-scoped company name, subtitle and validated accent color; owner-only settings API and dashboard form; startup defaults and cross-tenant regression tests.

**Next:** Apply the same brand identity to authentication, public pages and generated HTML/PDF reports with safe, attributable scanner notices; add a logo upload pipeline with size, type and sanitization controls. Do not claim complete white-label coverage until every surface is verified.

**Acceptance:** Owner changes survive restart; non-owner cannot alter settings; changing one tenant does not affect another; report attribution and licenses remain intact; Docker and Python CI pass.

## Candidate Sprint 83 — SMB remediation workflow

**Goal:** Provide a small, useful web flow: pick an authorized scan, review prioritized findings and evidenced workload references, export a customer-readable action report.

**Acceptance:** An operator can demonstrate a complete scan-to-remediation workflow on a local Docker Compose test instance; no unsupported exposure assertions, tenant data leaks, or manual JSON editing required.

## Candidate Sprint 84 — Pilot readiness

**Goal:** Simple installation, first-run checklist, bounded demo data and feedback collection; verify installation and end-to-end workflows with a real pilot before charging.

**Acceptance:** Reproducible demo, verified deployment/security defaults, clear pricing experiment and evidence of customer feedback (not invented).

Update sprint statuses when PRs merge and tests actually pass. Maintain the detailed per-sprint record in `docs/SPRINT_81.md` and successors.
