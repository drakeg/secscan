# Sprint 83 — White-label MVP

## Customer problem

Managed security service providers need to deliver one cohesive assessment product under their own brand. The existing scanner integration is unified technically, but the dashboard, login pages, public site and HTML reports currently contain static secscan labels. Editing source code would create fragile, unmaintainable forks.

## Increment 1 — DB-backed tenant identity (this PR)

- Tenant identity stored in the existing SQLite job database: company name (1–80 chars), subtitle (1–120 chars) and strict #RRGGBB accent color.
- The existing web application adds `GET /api/v1/branding` for authenticated users, and owner-only `PUT /api/v1/branding` using the current active tenant membership. A client cannot select an arbitrary tenant ID. Users outside the current tenant cannot read or modify its settings.
- The browser dashboard renders company name and subtitle with `textContent`, never `innerHTML`. It applies the validated accent as a CSS variable, changes the browser title, and shows the branding form only to authorized owners.
- Default install stays usable without any setup. Settings persist across service restart and require no new environment variables, paid hosting or external services.

## Explicit limits and follow-up work

This is **not yet complete white-label packaging**. Authentication screens, landing/billing pages, generated HTML and PDF reports, favicon, logo asset, outgoing notifications and customer-specific reports must consume the same trusted branding record in subsequent increments. Scanner engine names, dependencies, license notices, security disclosures and original author attribution must remain available and accurate.

## Acceptance

- Cross-tenant read separation and owner-only updates; no system actor write.
- Invalid, oversized or control-character content rejected.
- No injected HTML or script execution; branded values inserted as text only.
- Database reload persistence and safe default fallback.
- Python 3.12/3.14 quality, Docker smoke and CodeQL complete before merge.

**Cost:** Uses the existing SQLite database and frontend assets, adds no dependencies or recurring infrastructure ($0). **Rollback:** existing tenant settings are optional; resetting a tenant brand restores stock UI, and the new table is additive.
