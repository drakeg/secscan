# Sprint 82 — AWS inventory custody and provenance groundwork

## Customer value

MSP operators need to distinguish *when secscan received a customer-supplied cloud inventory* from *when AWS actually observed a workload*. A saved snapshot is not proof of cloud account ownership, current execution or internet reachability.

## Increment 1 — Server-owned custody receipts

- Store `received_at` (server UTC time) and `snapshot_sha256` (SHA-256 of the normalized, persisted JSON) with each tenant/source inventory row.
- Return `receipt` in the existing PUT/GET inventory API responses. It is explicitly marked `operator_provided_unverified` and does not change scan priority.
- Reject a new snapshot whose claimed discovery timestamp predates the existing tenant/source snapshot. Equal timestamps remain permitted for correction of operator data.
- Migrate old SQLite databases by adding nullable columns. Historical records have `receipt: null`; never fabricate when a legacy record was received.
- Keep account/session authorization, normalized validation and bounded upload rules unchanged.

## Threat model and boundaries

The digest is a *server-side integrity fingerprint*, not an AWS signature. A tenant may submit fabricated inventory or a future timestamp; neither the digest nor the receipt establishes AWS identity, customer ownership, credential trust, or discovery freshness. Do not auto-enrich vulnerability reports or assert exposure. A later authenticated in-service AWS discovery path must bind the executing tenant to approved account scopes and credential identity; use independent AWS STS/account checks, least-privilege allowlists and freshness controls before upgrading provenance to verified.

## Acceptance criteria

- Same-tenant PUT/GET returns a matching receipt that survives service restart.
- Different tenants cannot read one another's inventory or custody receipts.
- Rejected out-of-order or malformed updates preserve the previously stored snapshot and receipt.
- Existing SQLite rows remain available without invented receipt metadata.
- Python 3.12/3.14 preflight, Docker smoke and CodeQL pass before merge.

**Cost / migration:** SQLite columns only, no new cloud calls or services, no paid dependency, estimated additional recurring cost $0. Rollback is to stop using the optional receipt fields; previously stored inventories remain readable. Database column additions are additive and need not be removed.

## Following increment

Bind inventory snapshots to *service-executed*, approved AWS discovery identities and record verified source evidence. Do not treat tenant-supplied JSON as verified AWS telemetry.
