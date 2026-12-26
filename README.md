# soc-toolbox (Charlie kerennnn)

<p align="center">
  <strong>SOC Analyst Toolbox — IOC correlation, scan merging, IR case workspace</strong><br>
  Built by SOC analysts, for SOC analysts.
</p>

A self-hosted SOC toolbox: single-page React frontend (Vite + TypeScript) with an Express API under `api/`. Correlates IOCs across VirusTotal, AbuseIPDB, Abuse.ch/URLhaus, OTX, and URLScan.io with weighted verdict scoring, plus scan merging, team-filter management, and an IR case workspace. All threat-intel credentials stay server-side; the browser only talks to same-origin `/api/*` routes.

## Features

- **IOC correlation** — IP / domain / hash lookup across 5 threat-intel sources with configurable trust weights and risk-factor bonuses; GeoIP (ipinfo / keyless fallback) and RDAP enrichment as context-only
- **Scan merger** — merge multi-source scan exports (DCI, CTBC, BPRKS, PAC CSV) into one view, 20k IP cap per batch
- **IR case workspace** — case notes, IOC tracking, events, dev scope per investigation
- **Team filter management** — PAC/CHARLIE client IP scoping with immutable audit trails
- **API keys** — per-user keys with type restrictions for programmatic access
- **Admin** — user management with roles, team access, and session revocation

## Architecture

```
┌─────────────┐     same-origin      ┌──────────────────┐     service_role      ┌──────────┐
│  React SPA  │ ───────────────────▶ │  Express API     │ ────────────────────▶ │ Supabase │
│  (Vite/TS)  │      /api/* only     │  (server.js)     │   (bypasses RLS —     │ Postgres │
└─────────────┘                      └──────────────────┤    auth enforced       └──────────┘
                              ▲                         │    in handlers)
     VT / AbuseIPDB / Abuse.ch │  ◀────────────────────┘
     OTX / URLScan / RDAP / GeoIP      (outbound enrichment, server-side only)
```

- `server.js` — hardened Express server: security headers, CSP, auth middleware, rate limiting, request caps
- `api/` — route handlers, one file per endpoint; shared primitives in `_auth.js`, `_ioc.js`, `_ratelimit.js`, `_webhook-security.js`
- `src/` — React frontend (TypeScript, Vite)
- `supabase/` — SQL migrations, applied in order (see Database below)

## Getting started

### Prerequisites

- Docker + Docker Compose
- A Supabase project (or any Postgres with the migrations applied)
- Threat-intel API keys (VirusTotal at minimum)

### Setup

```bash
git clone https://github.com/MooH-Nipu/Kerennnn.git
cd Kerennnn
cp .env.example .env
cp .env.example .env.local
# Edit .env.local with local secrets and overrides.
docker compose up -d --build
```

App runs on port `3000`. For frontend-only development: `npm run dev` (Vite; API-backed workflows still require Docker Compose).

### Database

Apply SQL in this order:

1. [supabase/app_users.sql](supabase/app_users.sql)
2. [supabase/vt_ip_cache.sql](supabase/vt_ip_cache.sql)
3. [supabase/vt_ip_cache_add_identifier.sql](supabase/vt_ip_cache_add_identifier.sql)
4. [supabase/vt_ip_cache_add_correlation.sql](supabase/vt_ip_cache_add_correlation.sql)
5. [supabase/vt_ioc_cache.sql](supabase/vt_ioc_cache.sql)
6. [supabase/login_attempts.sql](supabase/login_attempts.sql)
7. [supabase/audit_log.sql](supabase/audit_log.sql)
8. [supabase/team_filter.sql](supabase/team_filter.sql)
9. [supabase/security_hardening.sql](supabase/security_hardening.sql)
10. [supabase/charlie_multi_client_filter.sql](supabase/charlie_multi_client_filter.sql)
11. [supabase/multi_team_access.sql](supabase/multi_team_access.sql)
12. [supabase/api_keys.sql](supabase/api_keys.sql)
13. [supabase/api_usage.sql](supabase/api_usage.sql)
14. [supabase/api_usage_aggregation.sql](supabase/api_usage_aggregation.sql)
15. [supabase/ip_scan_events.sql](supabase/ip_scan_events.sql)
16. [supabase/user_prefs.sql](supabase/user_prefs.sql)
17. [supabase/user_prefs_navigation_labels.sql](supabase/user_prefs_navigation_labels.sql)
18. [supabase/user_webhooks.sql](supabase/user_webhooks.sql)
19. [supabase/scan_history.sql](supabase/scan_history.sql)
20. [supabase/storage_retention.sql](supabase/storage_retention.sql)
21. [supabase/ir_case_workspace.sql](supabase/ir_case_workspace.sql) — creates base `ir_cases` on fresh installs; additive on existing databases.
22. [supabase/security_rls_and_integrity.sql](supabase/security_rls_and_integrity.sql) — adds session versions and database access controls.
23. [supabase/bugfix_integrity.sql](supabase/bugfix_integrity.sql) — stable IR owner IDs and automatic session revocation on password changes. Apply before deploying this release, including on existing installations.

For an existing installation, back up `app_users` and `ir_cases`, then apply the
two integrity migrations above before deploying the new application. IR owners
are backfilled once using current usernames; development cases use their existing
creator IDs. Cases whose original owner can no longer be identified need an
administrator to assign `created_by_id` explicitly. Later renames or username
reuse do not change ownership.

`multi_team_access.sql` is additive: it keeps `app_users.role` and legacy RPC signatures intact while adding PAC/CHARLIE memberships. Apply it before deploying app code that reads `team_access`.

Existing databases that still contain legacy PAC copies must then apply
[supabase/team_filter_storage_optimization.sql](supabase/team_filter_storage_optimization.sql).

### Security migration release procedure

**Backup before migration:** export `app_users`, `audit_log`, `team_filter_ips`, and `team_filter_audit`. Before storage consolidation, also export legacy `merger_scanned_ips*` tables.

Verify after applying:

```sql
select trigger_name from information_schema.triggers
where trigger_name in ('team_filter_audit_immutable', 'audit_log_immutable');

select routine_name from information_schema.routines
where routine_schema = 'public'
  and routine_name in ('mutate_team_filter', 'record_team_filter_event', 'mutate_app_user');

select team, count(*) from public.team_filter_ips group by team order by team;
```

Before required migrations exist, authorized Team Filter requests intentionally return `503 ERR_SCHEMA_NOT_READY`.

**Rollback:** roll application back first. Keep data and audit tables intact, then remove only hardening wrappers:

```sql
begin;
drop trigger if exists team_filter_audit_immutable on public.team_filter_audit;
drop trigger if exists audit_log_immutable on public.audit_log;
drop function if exists public.record_team_filter_event(uuid, text, text, text, text, integer, integer, jsonb);
drop function if exists public.mutate_app_user(uuid, text, uuid, text, text, text, jsonb);
drop function if exists public.reject_audit_mutation();
commit;
```

Production uses Docker named volume `kerennnn-data` for writable VT quota state. Copy existing `data/vt-key-state.json` into that volume before first hardened recreate.

## Environment variables

| Variable | Used by | Purpose |
| --- | --- | --- |
| `SUPABASE_URL` | all DB handlers | Supabase project URL |
| `SUPABASE_SERVICE_ROLE_KEY` | all DB handlers | Service role key (server only; **bypasses RLS** — never expose to the client) |
| `APP_AUTH_SECRET` | `api/_auth.js`, `api/auth/login.js` | **Required for auth.** HMAC secret for signing session cookies. All `/api/*` data endpoints reject requests without a valid session |
| `COOKIE_SECURE` | `api/_auth.js` | Optional. Force the `Secure` cookie flag (defaults to on in production) |
| `LOGIN_MAX_ATTEMPTS` | `api/_ratelimit.js` | Optional. Failed logins per (username, IP) before lockout (default 10) |
| `LOGIN_WINDOW_MINUTES` | `api/_ratelimit.js` | Optional. Lockout window in minutes (default 15) |
| `MERGER_API_PASSWORD` | `api/scan-merger.js` | Optional. If set, requests must also send header `X-Merger-Password` with this value |
| `VT_API_KEY` | `api/vt.js`, `api/correlate.js`, `api/health.js` | VirusTotal API key |
| `VT_API_KEY_2` … `VT_API_KEY_10` | same | Optional extra VT keys for rotation |
| `ABUSEIPDB_API_KEY` | `api/correlate.js` | AbuseIPDB (IP only) |
| `ABUSECH_API_KEY` or `URLHAUS_API_KEY` | `api/correlate.js` | Abuse.ch / URLhaus (IP + domain) |
| `OTX_API_KEY` | `api/correlate.js` | AlienVault OTX (all types) |
| `URLSCAN_API_KEY` | `api/correlate.js` | URLScan.io — live browser scan + screenshot (domain only). Adds ~10–15s latency for domain IOCs |
| `IPINFO_TOKEN` | `api/correlate.js` | Optional. GeoIP enrichment via ipinfo.io. If unset, falls back to keyless `ipwho.is`. RDAP uses keyless `rdap.org` |
| `TRUST_VT` | `api/correlate.js` | Optional weight multiplier for VirusTotal (base 0.30) |
| `TRUST_ABUSEIPDB` | `api/correlate.js` | Optional weight multiplier for AbuseIPDB (base 0.20) |
| `TRUST_ABUSECH` | `api/correlate.js` | Optional weight multiplier for Abuse.ch / URLhaus (base 0.20) |
| `TRUST_OTX` | `api/correlate.js` | Optional weight multiplier for AlienVault OTX (base 0.15) |
| `TRUST_URLSCAN` | `api/correlate.js` | Optional weight multiplier for URLScan.io (base 0.20) |

**Correlation source weights** (base values, higher = more trusted):
VirusTotal 0.30 · AbuseIPDB 0.20 · Abuse.ch 0.20 · URLScan.io 0.20 · OTX 0.15.
Enrichment (RDAP/GeoIP) is **context-only** — no verdict/weight, contributes only via risk-factor bonuses.
Sources with no API key configured are silently excluded from results (no "SKIPPED" rows shown).

Threat-intelligence credentials stay server-side. Frontend calls same-origin `/api/*` routes only.

## Security / trust boundary

- **The API is the only trust boundary.** Every handler uses
  `SUPABASE_SERVICE_ROLE_KEY`, which **bypasses Row Level Security**. There is no
  RLS enforcement at the database layer — access control is enforced entirely in
  the `api/` handlers via `requireAuth` / `requireRole` (see `api/_auth.js`).
- **Never call Supabase from the browser** and never ship the service-role key to
  the client. The frontend talks only to same-origin `/api/*` routes.
- **Authentication is mandatory.** `/api/vt`, `/api/correlate`, `/api/scan-merger`,
  `/api/ir-cases*`, and `/api/ip-cache/*` (writes) all require a valid session
  cookie. `/api/admin/users` and `/api/ip-cache/cleanup` additionally require the
  `admin` role.
- **Login brute-force** uses persistent username+IP history plus a fail-safe local per-IP budget when database logging is unavailable.
- **Audit trails are immutable.** Team Filter and admin-user mutations use database RPCs so state changes and success audits commit atomically; denied/failed Team Filter actions are recorded separately without payloads.
- **Security headers** (CSP, HSTS, `X-Frame-Options: DENY`,
  `X-Content-Type-Options: nosniff`, `Referrer-Policy`) are set in `server.js`.
- **Error responses are sanitized** — raw Supabase/Postgres error messages are
  logged server-side and never returned to the client (`api/_errors.js`).

## Scripts

- `npm test` — run all Node tests under `api/` (`node --test api/`)
- Database regression tests use embedded PostgreSQL (PGlite), with no server credentials or Docker required.
- `npm run lint` — ESLint on `api/` and `src/`
- `npm run typecheck` — `tsc --noEmit`
- `npm run test:e2e:dev` — desktop+narrow Playwright suite with exact synthetic-user cleanup
- `npm run test:e2e:prod` — read-only desktop+narrow production smoke; mutating API requests are blocked
- `npm run test:e2e:local` — desktop+narrow browser regressions against a local build with mocked APIs; no server credentials required (`npx playwright install chromium` once).
- `npm run release:check` — source gates, fresh dev Docker build, and full dev browser E2E
- `npm run format` — Prettier write for `api/**/*.js` and `src/**/*.{ts,tsx}`

CI runs lint → typecheck → tests → build → local browser regressions → browser-suite discovery on every push/PR
(see `.github/workflows/ci.yml`). Dev and production currently share Supabase, so only dev synthetic fixtures mutate data; production smoke is read-only.

## Deploy

Production uses Docker on port `3000`. `dist/` is generated inside the multi-stage image and intentionally not tracked.

## Contributing

Private project. Contributions are by invitation only — open an issue first if
you have been granted access.

## License

Copyright © 2026 Febry Alvian. All rights reserved.

This project is proprietary — see [LICENSE](LICENSE) for terms. Copying,
modification, or distribution without written permission is prohibited.
Licensing inquiries: febryalvianjulianto@gmail.com
