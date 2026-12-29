# VulnTrack — Development Progress

Last updated: 2026-12-29

## Phase Overview

| Phase | Description | Status | Notes |
| --- | --- | --- | --- |
| Phase 1 | Project setup, environment configuration, React, FastAPI, PostgreSQL & Docker | **Complete & Verified** | React ↔ FastAPI ↔ PostgreSQL 16.16 (HTTP 200 ready) and Redis 7.4.12 verified live. `psycopg2` driver mismatch fixed. |
| Phase 2 | Authentication, JWT, Argon2 hashing, roles & protected routes | **Complete, Audited & Verified Live** | Live Alembic migration `0001_phase2_auth` (`alembic check` clean — zero drift); 16/16 backend tests, 6/6 frontend tests, clean Vite build, and full live Analyst + Admin RBAC E2E verified via Vite proxy. |
| Phase 3 | Asset management, ownership & target allowlisting | **Complete, Audited & Verified Live** | Alembic `0002_phase3_assets` upgrade/downgrade/re-upgrade verified (`alembic check` clean); 39/39 backend tests (2.86s), 10/10 frontend tests (3.38s), clean Vite build, and live E2E verified via Vite proxy. |
| Phase 4 | OWASP ZAP integration, Celery & Redis background scan jobs | **Complete & Verified Live** | Alembic `0003_phase4_scans` upgrade/downgrade/re-upgrade (`alembic check` clean); 45/45 backend tests, 13/13 frontend tests, clean Vite build; **live E2E passive OWASP ZAP 2.17.1 scan against isolated `http://juice-shop:3000` completed (`5% → 52% → 56% → 60% → 100%`) persisting 18 real raw alerts!** |
| Phase 5 | Vulnerability parsing, classification, deduplication & CVSS | **Complete, Audited & Verified Live** | Alembic `0004_phase5_vulnerabilities` (`alembic check` clean); **64/64 backend tests**, 13/13 frontend tests, clean Vite build; processed all **650 real Juice Shop `scan_alerts`** into **553 unique vulnerabilities** & **650 detections** (97 cross-scan duplicates merged, 100% idempotent with `updated=0`, all `UNVERIFIED` by default, zero fabricated CVSS). |
| Phase 6 | Frontend dashboard, charts, tables & detail pages | **Complete, Audited & Verified Live** | SQL-aggregated `/api/v1/dashboard/*` APIs (zero schema migrations); React `Dashboard.jsx` (Recharts), `Vulnerabilities.jsx`, `VulnerabilityDetails.jsx`; **68/68 backend tests**, **20/20 frontend tests**, clean Vite build; verified 100% match against live PostgreSQL SQL for both `ADMIN` and `SECURITY_ANALYST`. |
| Phase 7 | Remediation management, assignments & rescan verification | **Complete, 10/10 Compliance-Audited & Verified Live** | Alembic `0007_phase7_rem_soft_del` (`alembic check` clean); manual-fix-pending-verification, coverage-aware `INCONCLUSIVE`, exact endpoint seeding, **soft-delete archival preserving all comments/history/verifications**; **73/73 backend tests**, **24/24 frontend tests**, clean Vite build. |
| Phase 8 | PDF reports, notifications & audit logging | **Complete, Audited & Verified Live** | Alembic `0008_phase8_rep_notif_audit` (`alembic check` clean); ReportLab PDF reports (`OVERALL`/`ASSET`/`SCAN`), persistent deduplicated notifications, append-only redacted audit logs, UI pages (`/reports`, `/notifications`, `/audit-logs`) + live bell badge sync; **77/77 backend tests**, **29/29 frontend tests**, clean Vite build. |
| Phase 9 | Full test suite, security audit, Docker verification & final docs | **Complete & Verified** | HTTP security headers + prod startup guard, `react-router-dom@7.18.8` (**0 runtime advisories**), `React.lazy` splitting (`879.87 kB` → **`292.19 kB`**, **-66.8%**), live Redis card on `SystemStatus.jsx`, `.github/workflows/ci.yml`, `test_phase9_integration.py` (Workflows 1–6); **80/80 backend pytest**, **30/30 frontend Vitest**, Docker Compose valid & live DB/Redis/ZAP healthy. |

## Phase 1 Completed Items

- Monorepo layout (`backend/`, `frontend/`, `docker-compose.yml`, `.env.example`, `.gitignore`, `README.md`, `DEVELOPMENT_PROGRESS.md`).
- Modular FastAPI backend (`routes/`, `models/`, `schemas/`, `services/`, `security/`, `database/`, `workers/`, `integrations/`, `utils/`).
- Live liveness (`GET /api/v1/health`) and PostgreSQL + Redis readiness (`GET /api/v1/health/ready`) endpoints.
- Fixed PostgreSQL driver mismatch (`postgresql+psycopg://` → `postgresql+psycopg2://`) in `docker-compose.yml` and `backend/.env.example`.
- Dark-mode React 18 + Vite 6 + Tailwind CSS shell (`AppShell.jsx`, `SystemStatus.jsx`).

## Phase 2 Completed Items

- **Configuration & Dependencies:**
  - Installed `argon2-cffi`, `email-validator`, and `slowapi` (with existing `PyJWT`) and updated `backend/requirements.txt`.
  - Extended `app/utils/config.py` with `JWT_SECRET_KEY` (no hardcoded default; fails fast if missing/<32 chars), `JWT_ALGORITHM` allowlist (`HS256`/`HS384`/`HS512`), `ACCESS_TOKEN_EXPIRE_MINUTES`, `REFRESH_TOKEN_EXPIRE_DAYS`, `COOKIE_SECURE`, `COOKIE_SAMESITE`, and `RATE_LIMIT_ENABLED`.
  - Generated local gitignored `backend/.env` with a cryptographically random 64-hex-char `JWT_SECRET_KEY`.
  - Updated `.env.example`, `backend/.env.example`, and `docker-compose.yml`.
- **Database Models & Alembic Migration:**
  - Updated `app/database/base.py` to use dialect-agnostic `sqlalchemy.Uuid(as_uuid=True)` (native `UUID` on PostgreSQL, testable on SQLite).
  - Created `app/models/user.py` (`User`, `UserRole` enum: `ADMIN`, `SECURITY_ANALYST`).
  - Created `app/models/refresh_token.py` (`RefreshToken` with SHA-256 `token_hash`, `jti`, `family_id`, `expires_at`, `revoked_at`, `replaced_by_jti`, `user_agent`, `ip_address`).
  - Created Alembic migration `backend/alembic/versions/0001_phase2_auth.py` and verified generated PostgreSQL DDL via `alembic upgrade head --sql`.
- **Security Layer (`backend/app/security/`):**
  - `password.py`: Argon2id hashing/verification, dummy hash timing-leak mitigation, automatic rehash check, password complexity validation.
  - `jwt.py`: Short-lived signed access JWTs, CSPRNG opaque refresh tokens (SHA-256 hashed in DB), `HttpOnly` + `SameSite` cookie helpers scoped to `/api/v1/auth`.
  - `dependencies.py`: `get_current_user` (rejects missing/invalid/expired tokens & inactive users) and `require_roles(...)` RBAC dependency.
  - `rate_limiter.py`: SlowAPI IP-based limiter + centralized `429` JSON handler and `WWW-Authenticate: Bearer` on `401` in `app/utils/exceptions.py`.
- **Services & API Routes:**
  - `app/services/auth_service.py`: Registration (always forces `SECURITY_ANALYST`), login, token issuance, atomic refresh rotation with reuse-attack family revocation, logout revocation, and full-user session revocation.
  - `app/services/user_service.py`: Self profile & password update (revokes sessions on password change), admin-only paginated user list, role update (no self-demotion), status update (no self-deactivation, revokes sessions on disable).
  - `app/routes/auth.py`: `POST /auth/register`, `POST /auth/login`, `POST /auth/refresh`, `POST /auth/logout`, `GET /auth/me`, `PUT /auth/me`.
  - `app/routes/users.py`: Admin-only `GET /users`, `PATCH /users/{user_id}/role`, `PATCH /users/{user_id}/status`.
  - `app/utils/create_admin.py`: Safe CLI helper to bootstrap an initial `ADMIN` account.
- **Frontend Auth & Protected Routing:**
  - `src/services/api.js`: `withCredentials: true`, in-memory access token storage (no `localStorage`), request `Authorization` header injection, single-flight silent refresh on `401`.
  - `src/services/authService.js`, `src/contexts/AuthContext.jsx`, `src/components/ProtectedRoute.jsx`, `src/components/ui/Input.jsx`.
  - Pages: `src/pages/Login.jsx`, `src/pages/Register.jsx`, `src/pages/Settings.jsx` (profile update, password change, Admin-only User Management table).
  - Updated `src/layouts/AppShell.jsx` (unlocked Settings, added user info, role badge & Sign Out) and `src/App.jsx` (protected routing).

## Phase 3 Completed Items

- **Configuration:** Added `ALLOW_SCAN_TARGETS` (explicitly approved lab target origins only; empty by default in `config.py`), `DNS_LOOKUP_TIMEOUT_SECONDS`, and `MAX_TARGET_REDIRECTS` to `app/utils/config.py`, `backend/.env.example`, and local `backend/.env` (`http://localhost:3000,http://localhost:8081` for Juice Shop & WebGoat).
- **Database Model & Migration (`0002_phase3_assets`):**
  - Created `app/models/asset.py` (`Asset`, enums `AssetEnvironment`, `AssetType`, `AssetCriticality`, `AuthorizationStatus`) with `owner_id` FK (`ON DELETE CASCADE`), `authorized_by_id` FK (`ON DELETE SET NULL`), unique constraint `uq_assets_owner_target_url`, and indexes on searchable/filterable columns.
  - Added `assets` relationship on `User` and registered models in `app/models/__init__.py`.
  - Verified live Alembic `upgrade head`, `check` (zero drift), `downgrade -1`, and re-`upgrade head` on PostgreSQL 16.16 preserving all existing users.
- **Target Validation & Authorization (`app/security/target_validator.py`):**
  - Strict `http`/`https` scheme enforcement, URL length/control-char checks, embedded-credential blocking, IDNA hostname normalization, numeric/octal/hex IPv4 obfuscation blocking, IPv4-mapped IPv6 unwrapping.
  - Unconditional cloud metadata blocking (`169.254.169.254`, `169.254.170.2`, `100.100.100.200`, `fd00:ec2::254`, `metadata.google.internal`, etc.) even if allowlisted.
  - Loopback/private/link-local/reserved/unspecified IP blocking unless explicitly in `ALLOW_SCAN_TARGETS`.
  - Pre-scan DNS rebinding defense (`revalidate_target_before_scan`, ready for Phase 4 workers) — **fixed during testing** so public FQDNs can never resolve to loopback/private IPs even if allowlisted.
  - Redirect validation (`validate_redirect_target`) blocking HTTPS→HTTP downgrades, cross-origin redirects, and exceeding `MAX_TARGET_REDIRECTS`.
- **Schemas, Service & Routes:**
  - `app/schemas/asset.py` (`AssetCreateRequest` omits `owner_id`, `authorization_status`, `is_active` to prevent mass-assignment).
  - `app/services/asset_service.py` (ownership isolation, admin global access, search/filter/pagination, automatic reset of `authorization_status` to `PENDING` when `target_url` changes, admin authorization enforcing `ALLOW_SCAN_TARGETS`).
  - `app/routes/assets.py`: `POST /assets`, `GET /assets`, `GET /assets/{asset_id}`, `PUT /assets/{asset_id}`, `DELETE /assets/{asset_id}`, `PATCH /assets/{asset_id}/status`, and Admin-only `PATCH /assets/{asset_id}/authorization`.
  - No OWASP ZAP or active scanning introduced in Phase 3.
- **Frontend UI:**
  - `src/services/assetService.js`, `src/components/assets/AssetBadges.jsx`, `AssetFormModal.jsx`, `ConfirmDialog.jsx`.
  - `src/pages/Assets.jsx` (list, search, 5 filters, pagination, add/edit modal, status toggle, delete dialog, loading/empty/error states).
  - `src/pages/AssetDetails.jsx` (metadata, owner, allowlist indicator, authorization state, Admin-only authorization panel, Scan History empty state for Phase 4).
  - Unlocked **Assets** nav link in `AppShell.jsx`, registered `/assets` & `/assets/:assetId` in `App.jsx`, updated roadmap in `SystemStatus.jsx`.

## Phase 3 Audit Fixes Applied

1. **`backend/app/services/asset_service.py`:** Fixed `serialize_asset()` fallback when a stored target URL is no longer valid under current `ALLOW_SCAN_TARGETS` (returns `allowlisted=False` instead of passing a full URL to `is_origin_allowlisted`).
2. **`backend/app/security/target_validator.py`:** In `validate_redirect_target()`, explicitly reject blank `Location` headers (`INVALID_REDIRECT`) and evaluate HTTPS→HTTP downgrades before allowlist checks so `UNSAFE_REDIRECT_DOWNGRADE` is returned accurately.
3. **`backend/tests/test_assets.py`:** Removed unused `asset_service` import/assertion; added tests for allowlist-removal serialization, explicit `UNSAFE_REDIRECT_DOWNGRADE`, and empty redirect `Location` rejection.
4. **`backend/.env.example`:** Updated `APP_VERSION` template from `0.1.0` to `0.3.0`.

## Phase 4 Completed Items

- **Dependencies & Config:**
  - Installed `celery>=5.4.0,<6.0.0` and upgraded `redis>=6.1.0,<8.0.0` (`redis 7.4.1`) in `backend/.venv` and `backend/requirements.txt` after catching a live `kombu 5.7` / `redis-py 5.3.1` version mismatch when booting the Celery worker.
  - Added Celery/ZAP configuration to `app/utils/config.py`, `.env.example`, `backend/.env.example`, and local `backend/.env` (random `ZAP_API_KEY`, `ALLOW_SCAN_TARGETS` includes `http://juice-shop:3000,http://webgoat:8080`).
  - Updated `docker-compose.yml` to add `celery-worker` service and pass ZAP/Celery env vars (preserving all existing services; ZAP bound strictly to `127.0.0.1:8090:8080`).
- **Database Models & Migration (`0003_phase4_scans`):**
  - Created `app/models/scan.py` (`Scan`, `ScanAlert`, enums `ScanType`, `ScanStatus`, check constraints `ck_scans_progress_range` and `ck_scans_alerts_count_nonneg`).
  - Verified live Alembic `upgrade head`, `check` (zero drift), `downgrade -1`, and re-`upgrade head` on PostgreSQL 16.16.
- **OWASP ZAP Integration & Celery Worker:**
  - `app/integrations/zap_client.py`: Typed `httpx` wrapper using `X-ZAP-API-Key` header (never leaked in query strings/logs), `Host: zap` routing fix for ZAP 2.17.1 through host port mappings, strict per-origin scoped contexts (`^<origin>(/.*)?$`), conservative rate/depth/duration limits, health check, spider/passive/active controls, scoped alert collection.
  - `app/workers/celery_app.py`: Redis broker/backend with JSON-only serialization, `task_acks_late=True`, `worker_prefetch_multiplier=1`, soft/hard time limits.
  - `app/workers/scan_tasks.py`: `run_scan_task` performs mandatory pre-scan `revalidate_target_before_scan`, scoped spider + passive wait + optional controlled active scan, DB cancellation polling, wall-clock & soft-timeout handling, idempotent raw alert persistence (`raw_payload` preserved verbatim for Phase 5), and context cleanup in `finally:`.
- **Target Validator Enhancement:**
  - Updated `revalidate_target_before_scan` in `app/security/target_validator.py` so non-production environments allow single-label Docker-internal lab targets (`juice-shop`, `webgoat`) explicitly listed in `ALLOW_SCAN_TARGETS` to be resolved by the isolated ZAP container (production and all FQDNs still fail closed).
- **Schemas, Service & Routes:**
  - `app/schemas/scan.py`, `app/services/scan_service.py`, `app/routes/scans.py`: `GET /scans/health`, `POST /scans` (`202 Accepted`), `GET /scans`, `GET /scans/{scan_id}`, `GET /scans/{scan_id}/status`, `POST /scans/{scan_id}/cancel`.
  - Enforces authentication, ownership/ADMIN isolation, active asset, `AUTHORIZED` status, allowlist + SSRF/rebinding revalidation, and duplicate concurrent scan prevention (`409 Conflict`).
- **Frontend UI:**
  - `src/services/scanService.js`, `src/components/scans/ScanBadges.jsx`, `StartScanModal.jsx`.
  - `src/pages/Scans.jsx` (ZAP health badge, Start Scan modal, filters, history table, auto-polling active scans every 3s, cancel action, pagination).
  - `src/pages/ScanDetails.jsx` (2s lightweight polling on `/status`, progress bar, Celery task ID, error banner, cancel button, expandable raw ZAP alerts & JSON payload preview).
  - Updated `AssetDetails.jsx` (working **Start Scan** button disabled when inactive/unauthorized/unallowlisted + real Scan History table), `AppShell.jsx` (unlocked **Scans** link, `Phase 4` badge), `App.jsx` (`/scans`, `/scans/:scanId`), and `SystemStatus.jsx`.

## Phase 5 Completed Items

- **Dependencies:** Installed `cvss>=3.2,<4.0` (`cvss 3.6`) for official FIRST.org CVSS v3.0/v3.1 vector parsing and score verification.
- **Database Models & Migration (`0004_phase5_vulnerabilities`):**
  - Created `app/models/vulnerability.py` with enums (`VulnerabilityCategory`, `VulnerabilitySeverity`, `ScannerConfidence`, `VerificationStatus`, `AssessmentSource`, `RiskPriority`) and 4 normalized tables: `vulnerabilities`, `vulnerability_detections`, `vulnerability_verification_history`, `vulnerability_assessments`.
  - Added `vulnerabilities` relationship on `Asset`; registered models in `app/models/__init__.py`.
  - Verified live Alembic `upgrade head` → `check` (zero drift) → `downgrade -1` → `upgrade head` on PostgreSQL 16.16 preserving all `650` existing `scan_alerts`.
- **Modular Processing Engine (`app/services/vuln_processing/`):**
  - `classifier.py`: Extensible `ZAP_PLUGIN_CATEGORY_MAP` covering SQLi, XSS, Missing Security Headers, Security Misconfiguration, Information Disclosure, and Authentication, plus CWE & OWASP tag fallbacks; unknown findings classified as `OTHER` (never discarded).
  - `normalizer.py`: Safe parsing (handles malformed/non-dict payloads, `"-1"` IDs, newline-separated reference URLs), independent severity vs confidence normalization, endpoint canonicalization, and deterministic SHA-256 fingerprinting (`asset_id`, `plugin_id`/`title`, `normalized_endpoint`, `http_method`, `parameter` — excludes `scan_id`, timestamps, evidence, description).
  - `cvss_risk.py`: Extracts scanner CVSS only when genuinely present (never fabricates), validates manual CVSS v3.0/v3.1 vectors/scores via `cvss.CVSS3` (rejects mismatches/out-of-range), and computes deterministic explainable internal risk priority (0–100 ranking score explicitly marked NOT an official CVSS score, listing unavailable inputs explicitly).
  - `processor.py`: Idempotent transactional `process_scan_alerts` using savepoints for concurrent insert safety, preserving `first_detected_at`, advancing `last_detected_at`, defaulting verification to `UNVERIFIED`, preserving original scanner evidence & CVSS, and hooked safely into `app/workers/scan_tasks.py` after `Scan.status = COMPLETED` (isolated rollback on failure).
- **Schemas, Service & Routes:**
  - `app/schemas/vulnerability.py`, `app/services/vulnerability_service.py`, `app/routes/vulnerabilities.py`, plus `GET /scans/{scan_id}/vulnerabilities` & `POST /scans/{scan_id}/process` in `app/routes/scans.py`.
  - Full RBAC & ownership isolation, pagination, search, filters (`severity`, `category`, `verification_status`, `confidence`, `priority`, `asset_id`), verification audit trail, and manual CVSS assessment history.
- **Frontend Scope:** Preserved Phases 1–4 UI untouched (`13/13` Vitest passing, clean Vite build). Full Vulnerabilities/Dashboard UI is reserved for Phase 6.

## Phase 5 Audit Fixes Applied

1. **`backend/app/services/vuln_processing/classifier.py`:** Removed dead `"10034"` (Heartbleed) placeholder entry and redundant `.pop("10034", None)`.
2. **`backend/app/services/vuln_processing/normalizer.py`:** Replaced implicit `max_len == 32` check in `_clean_identifier()` with explicit `treat_zero_as_missing: bool = True`.
3. **`backend/app/services/vuln_processing/cvss_risk.py`:**
   - Added `_first_present()` so legitimate numeric `0` / `0.0` scanner CVSS scores are preserved instead of skipped as falsy.
   - Replaced naive substring matching (`"high"`, `"critical"`) with word-boundary regexes and negation guards so phrases like `"Not high risk"` / `"No active exploit"` / `"Not critical"` do not falsely inflate risk priority.
   - Added shared `to_utc()` and `pick_effective_cvss()` helpers to eliminate duplication and prevent naive/aware datetime comparison errors.
4. **`backend/app/services/vuln_processing/processor.py`:** Tracked a `changed` flag so idempotent reprocessing accurately reports `vulnerabilities_updated=0` when no fields or detections changed; reused `to_utc()`.
5. **`backend/app/services/vulnerability_service.py`:** Escaped SQL `LIKE` wildcards (`\`, `%`, `_`) in `search` (`escape="\\"`), reused `pick_effective_cvss()` and `to_utc()`.
6. **`frontend/src/layouts/AppShell.jsx`:** Corrected locked **Vulnerabilities** sidebar badge from `P5` to `P6` to match the Phase 6 UI plan.
7. **`backend/tests/test_vulnerabilities.py`:** Added regression tests for `cvss_score=0.0`, negated exploitability/impact phrasing, Heartbleed `10034 -> OTHER`, `vulnerabilities_updated == 0` on idempotent reprocess, wildcard search escaping, `confidence`/`verification_status`/`asset_id` filters, `404`/`422`, and `400` on reprocessing non-`COMPLETED` scans.

## Phase 6 Completed Items

- **Backend Dashboard Analytics (zero schema migrations, pure SQL aggregations):**
  - `backend/app/schemas/dashboard.py`: Typed Pydantic v2 schemas (`DashboardSummaryResponse`, `SeverityDistributionItem`, `DashboardRecentScanItem`, `DashboardRecentVulnerabilityItem`, `AssetRiskOverviewItem`).
  - `backend/app/services/dashboard_service.py`: Database-level aggregations (`func.count`, `case`, `group_by`, `outerjoin`) strictly scoped by `Asset.owner_id == current_user.id` for `SECURITY_ANALYST` and global for `ADMIN`. Never loads full vulnerability inventory into Python memory; preserves Phase 5 risk scores directly.
  - `backend/app/routes/dashboard.py` (registered in `app/routes/__init__.py`): `GET /api/v1/dashboard/summary`, `/severity-distribution`, `/recent-scans`, `/recent-vulnerabilities`, and `/asset-risk` (all authenticated).
  - Enhanced `GET /api/v1/vulnerabilities` (`app/routes/vulnerabilities.py`, `app/services/vulnerability_service.py`) to support optional `scan_id` filter and server-side search across `Asset.name` and `Vulnerability.category` (with LIKE wildcard escaping preserved).
- **Frontend Services & Reusable Components:**
  - `frontend/src/services/dashboardService.js`, `frontend/src/services/vulnerabilityService.js`, `frontend/src/components/ui/Toast.jsx`.
  - Dashboard widgets (`frontend/src/components/dashboard/`): `StatCard.jsx`, `SeverityChart.jsx` (Recharts responsive bar chart), `RecentScans.jsx`, `RecentVulnerabilities.jsx`, `AssetRiskOverview.jsx`.
  - Vulnerability UI (`frontend/src/components/vulnerabilities/`): `VulnerabilityBadges.jsx`, `RiskPriorityIndicator.jsx`, `VulnerabilitySearch.jsx`, `VulnerabilityFilters.jsx`, `VulnerabilityTable.jsx`, `DetectionHistory.jsx`, `VerificationHistory.jsx`.
- **Frontend Pages & Routing:**
  - `frontend/src/pages/Dashboard.jsx`: 7 live statistic cards linking directly to filtered views, Recharts severity chart, recent scans, recent findings, asset-wise risk overview, and clear Phase 7 Remediation Progress notice (zero fabricated statistics).
  - `frontend/src/pages/Vulnerabilities.jsx`: URL-synced combined server-side search + 6 filters (`severity`, `category`, `asset_id`, `confidence`, `verification_status`, `priority` + `scan_id`) + server-side pagination + skeleton/empty/no-match/error+retry states.
  - `frontend/src/pages/VulnerabilityDetails.jsx`: Overview, affected asset link, CVSS vs 0–100 internal priority breakdown, strictly escaped technical details (`http`/`https`-only references), detection history linking to Scan Details, verification history + `ConfirmDialog`-gated status update + Toast feedback, and backend-validated manual CVSS v3.0/v3.1 assessment form.
  - Updated `App.jsx` (`/dashboard`, `/vulnerabilities`, `/vulnerabilities/:vulnerabilityId`), `AppShell.jsx` (unlocked **Dashboard** & **Vulnerabilities**, header badge `Phase 6`), `ScanDetails.jsx` (link to deduplicated findings), `Scans.jsx` (`?status=` query param support), and `src/tests/setup.js` (`ResizeObserver` polyfill for Recharts).
- **Tests Added:**
  - `backend/tests/test_dashboard.py` (3 tests: auth `401`, empty DB handling, full SQL aggregation + `ADMIN` vs `SECURITY_ANALYST` isolation + `limit` `422` + search by asset name/category + `scan_id` filter).
  - `frontend/src/tests/Dashboard.test.jsx` (3 tests: live dashboard render, empty states, API error + retry).
  - `frontend/src/tests/Vulnerabilities.test.jsx` (3 tests: combined filters/search/pagination, escaped HTML & safe ref links + histories on `VulnerabilityDetails`, empty state + error retry).

## Phase 6 Audit Fixes Applied

1. **`backend/app/services/dashboard_service.py`:**
   - Replaced score-threshold re-derivation (`_priority_from_max_score`) with SQL aggregation directly over the stored `Vulnerability.priority` column (`_priority_rank_expr()`), fixing a real bug where a `CRITICAL` asset with only `INFORMATIONAL` findings (`priority_score=19`, stored `priority=INFO`) could be misreported as `LOW`.
   - Extracted shared `_severity_count_exprs()` helper to eliminate duplicated SQL `SUM(CASE ...)` expressions across `get_dashboard_summary` and `get_asset_risk_overview`.
   - Removed unused `import uuid`.
2. **`frontend/src/services/api.js`, `assetService.js`, `scanService.js`, `vulnerabilityService.js`:** Extracted shared `stripEmptyParams(params)` helper to remove 3× duplicated query-param sanitization loops.
3. **`frontend/src/pages/Vulnerabilities.jsx`:** Made URL `searchParams` the single source of truth so clicking the sidebar **Vulnerabilities** link clears filters properly, browser back/forward works cleanly, and out-of-range pages (e.g., `?page=5` when only 2 pages exist) render a clear **Return to Page 1** state instead of invalid `Showing 61–20 of 20`.
4. **`frontend/src/pages/Scans.jsx`:** Synced `scanTypeFilter` and `statusFilter` when `searchParams` change externally (e.g., navigating between `/scans?status=COMPLETED` and `/scans`).
5. **`frontend/src/pages/VulnerabilityDetails.jsx`:** Reset form/dialog/error state cleanly when switching between different `:vulnerabilityId` routes, and added toast timer cleanup on unmount via `useRef`.
6. **Regression tests added:**
   - `backend/tests/test_dashboard.py`: added `test_asset_risk_uses_stored_priority_for_informational_only_critical_asset`.
   - `frontend/src/tests/Vulnerabilities.test.jsx`: added out-of-range page recovery test (`?page=5` → **Return to Page 1**).

## Phase 7 Completed Items

- **Database Models & Alembic Migration (`0005_phase7_remediation`):**
  - Created `backend/app/models/remediation.py` (`RemediationTask`, `RemediationComment`, `RemediationHistory`, `RemediationVerification`; enums `RemediationStatus`, `RemediationPriority`, `RescanVerificationOutcome`).
  - Added `remediation_tasks` relationship on `Vulnerability`; registered all models in `app/models/__init__.py`.
  - Verified live Alembic `upgrade head` → `current` → `check` (`No new upgrade operations detected.`) → `downgrade -1` → `upgrade head` on PostgreSQL `16.16`.
- **Backend Remediation Engine & Rescan Verification:**
  - `backend/app/schemas/remediation.py`: Typed Pydantic v2 request/response schemas (including `RemediationSummaryResponse` and `RemediationAssigneeOption`).
  - `backend/app/services/remediation_service.py`:
    - Duplicate active task guard (`409 ACTIVE_REMEDIATION_EXISTS`).
    - Strict state machine (`OPEN ↔ IN_PROGRESS`, `ACCEPTED_RISK` requiring reason & reopenable; manual `RESOLVED` strictly rejected with `400 RESOLUTION_REQUIRES_VERIFICATION`).
    - Safe assignment/reassignment/unassignment blocking nonexistent/inactive users.
    - Comments & immutable `remediation_history` audit trail.
    - Genuine rescan verification reusing Phase 4 `create_and_queue_scan()` + Phase 5 `VulnerabilityDetection` fingerprints (duplicate `PENDING` verification blocked with `409`).
    - Automatic reconciliation on `COMPLETED` (resolves **only** when fingerprint is not detected; reopens `RESOLVED` tasks if a future scan detects the vulnerability again), `CANCELLED`, `FAILED`, and `TIMED_OUT` via shared `_safe_reconcile_verifications()` in `app/workers/scan_tasks.py` and `cancel_scan()` in `app/services/scan_service.py`.
    - Live SQL-aggregated `get_remediation_summary()` powering both `/api/v1/remediation/summary` and extended `GET /api/v1/dashboard/summary` (`remediation_available: True`).
  - `backend/app/routes/remediation.py` (registered in `app/routes/__init__.py`): all 13 REST endpoints with strict RBAC & ownership isolation.
- **Frontend UI & Cross-Links:**
  - `frontend/src/services/remediationService.js`, `components/remediation/RemediationBadges.jsx`, `CreateTaskModal.jsx`.
  - `frontend/src/pages/Remediation.jsx` (6 live overview cards, search + 5 filters including overdue, server-side pagination, table, task creation modal).
  - `frontend/src/pages/RemediationDetails.jsx` (details, links to Vulnerability/Asset/Scan Details, Assignment UI, `ConfirmDialog`-gated Status Management, escaped Comments, History, Rescan Verification with live polling while `PENDING`).
  - Unlocked **Remediation** in `AppShell.jsx` (header badge `Phase 7`), wired `/remediation` & `/remediation/:taskId` in `App.jsx`, added **Create Remediation Task** button on `VulnerabilityDetails.jsx`, and replaced the Phase 7 notice on `Dashboard.jsx` with live SQL remediation metrics.
- **Tests Added:**
  - `backend/tests/test_remediation.py` (3 comprehensive suites covering auth `401`, ownership isolation `403`, inactive assignee `400`, duplicate active task `409`, manual `RESOLVED` block `400`, `ACCEPTED_RISK` reason enforcement & reopen, comments, history, overdue filters, dashboard integration, duplicate verification `409`, `CANCELLED`/`SCAN_FAILED`/`FAILED`/`PASSED` outcomes, and regression auto-reopen).
  - `frontend/src/tests/Remediation.test.jsx` (3 tests: summary cards + table + overdue badge + status filter, `RemediationDetails` escaped comments + history + comment/rescan actions, error + retry + empty state).
  - Updated `backend/tests/test_dashboard.py` & `frontend/src/tests/Dashboard.test.jsx` for live `remediation_available: true`.

## Phase 7 Audit Fixes Applied

1. **`backend/app/workers/scan_tasks.py` (Real live rescan audit catch!):** Live inspection of task `c957f97b` revealed that passive scan `06d64686` (`18` alerts) and active scan `0162324a` (`77` alerts) skipped the deep recursive SPA path `/assets/public/.../main.js` originally found in `9295e22d` (`555` alerts), causing a false `PASSED` / `RESOLVED` result. Added safe same-origin seeding of every pending verification task's exact `affected_url` and `normalized_endpoint` into OWASP ZAP before spidering (with `ValueError` guard on `urlsplit.port`).
2. **`backend/app/services/remediation_service.py` & `backend/app/routes/remediation.py`:**
   - Added `get_task_detail_reconciled()` and reused it in both `GET /remediation/{id}` and `get_task_verifications()` to eliminate redundant double eager-loading on every poll request and duplicate reconciliation loops.
   - Added no-op guard in `assign_remediation_task()` so reassigning to the same user does not pollute `remediation_history`.
3. **`frontend/src/pages/Remediation.jsx`:** Added out-of-range pagination recovery (**Return to Page 1**) and guarded range labels.
4. **`frontend/src/pages/RemediationDetails.jsx`:** Reset `statusConfirmOpen` / `deleteOpen` on route change, disabled **Save Assignment** when unchanged, and added a clear note that a running Celery worker is required for verification rescans.
5. **`backend/tests/test_remediation.py`:** Added assertion verifying no-op reassignment does not create duplicate history entries.

## Phase 7 Focused Compliance Audit Fixes (`0006_phase7_verify_cov`)

1. **Manual-fix-pending-verification workflow (Item #1 & #2):**
   - Added nullable `manual_fix_recorded_at` and `manual_fix_note` columns to `remediation_tasks` (`backend/app/models/remediation.py`, `backend/alembic/versions/0006_phase7_verification_coverage.py`).
   - Added `manual_fix_recorded` / `manual_fix_note` handling in `update_remediation_task()` (records `MANUAL_FIX_RECORDED` in `remediation_history`, keeps task `IN_PROGRESS` — never marks `RESOLVED`).
   - Added **Mark Fix Applied (Pending Verification)** button and cyan status banner on `frontend/src/pages/RemediationDetails.jsx`.
2. **Coverage-aware `INCONCLUSIVE` verification outcome (Items #3, #4 & #5):**
   - Added `INCONCLUSIVE` to `RescanVerificationOutcome` enum (`0006_phase7_verify_cov` using PostgreSQL `ALTER TYPE ... ADD VALUE IF NOT EXISTS`).
   - Added `_check_verification_coverage()` in `backend/app/services/remediation_service.py` blocking false `PASSED`/`RESOLVED` when: (a) a `PASSIVE` scan tries to verify an `ACTIVE`-only finding, (b) the vulnerability uses a non-`GET`/`HEAD` HTTP method, (c) `run_scan_task` recorded failed/skipped/cross-origin `access_url()` result, or (d) reconciling an older scan with alerts only on other endpoints.
   - Updated `backend/app/workers/scan_tasks.py` to capture exact per-endpoint `endpoint_results` (`accessed` / `failed` / `skipped_cross_origin`) and pass them into `_safe_reconcile_verifications()`.
   - Added `INCONCLUSIVE` badge (`Inconclusive Coverage`) to `frontend/src/components/remediation/RemediationBadges.jsx`.
3. **Regression tests added:**
   - `backend/tests/test_remediation.py`: `test_manual_fix_pending_verification_and_inconclusive_coverage_guards` (`72/72` passing).
   - `frontend/src/tests/Remediation.test.jsx`: manual fix pending verification action test (`23/23` passing).
4. **Soft-Delete Archival Implemented (Item #10 Resolved — `0007_phase7_rem_soft_del`):**
   - Added nullable indexed `deleted_at` column to `remediation_tasks` (`backend/app/models/remediation.py`, `backend/alembic/versions/0007_phase7_rem_soft_del.py`).
   - Updated `DELETE /api/v1/remediation/{task_id}` to soft-delete (set `deleted_at`, record `ARCHIVED` history event, idempotent on repeated `DELETE`) while preserving all `remediation_comments`, `remediation_history`, `remediation_verifications`, and the underlying `Vulnerability`.
   - Excluded archived tasks from normal lists, active summary/dashboard counts, duplicate-active-task checks, and scan reconciliation/regression reopening.
   - Blocked all mutations on archived tasks (`409 TASK_ARCHIVED`: `PATCH`, `/assign`, `/comments`, `/verify`) while preserving authorized read-only historical detail access (`ADMIN` / asset owner; `403` otherwise).
   - Updated `RemediationDetails.jsx` with **Archived Task (Read-Only)** banner, **Archive** button/dialog copy, and disabled mutation controls.

## Phase 8 Completed Items

- **Dependencies & Configuration:**
  - Installed `reportlab>=4.2.0,<5.0.0` (`reportlab 4.5.1`) in `backend/.venv` and added to `backend/requirements.txt`.
  - Added `reports_dir: str = "reports"` to `backend/app/utils/config.py` and `REPORTS_DIR=reports` to `backend/.env.example` (`backend/reports/*.pdf` is gitignored).
- **Database Models & Alembic Migration (`0008_phase8_rep_notif_audit`):**
  - Created `backend/app/models/report.py` (`Report`, `ReportType`, `ReportStatus`).
  - Created `backend/app/models/notification.py` (`Notification`, `NotificationType`, unique `(user_id, dedup_key)`).
  - Created `backend/app/models/audit_log.py` (`AuditLog`, append-only, nullable `actor_user_id` for system events).
  - Registered all new models and enums in `backend/app/models/__init__.py`.
  - Verified live Alembic `upgrade head` → `current` → `check` (`No new upgrade operations detected.`) → `downgrade -1` → `upgrade head` on PostgreSQL `16.16`.
- **Schemas, Services & Routes:**
  - Schemas: `backend/app/schemas/report.py`, `notification.py`, `audit_log.py`.
  - `backend/app/services/audit_service.py`: `sanitize_metadata` (redacts secrets/passwords/tokens), `record_audit_event`, `list_audit_logs`, `get_audit_log_for_user` (`ADMIN` global, `SECURITY_ANALYST` own actor events only).
  - `backend/app/services/notification_service.py`: `create_notification` (safe savepoint + `(user_id, dedup_key)` deduplication), `notify_critical_vulnerability`, `notify_scan_completed`, `notify_scan_failed`, `get_unread_count`, `list_notifications`, `get_notification_for_user`, `mark_notification_read`, `mark_all_notifications_read`, `delete_notification`.
  - `backend/app/services/report_pdf.py`: ReportLab Platypus renderer with XML escaping, URL soft-wrap hints, cover/metadata, executive summary, severity table (incl. `INFORMATIONAL`), remediation overview (incl. accepted-risk decisions), detailed findings table (capped at 250 rows with full DB summary counts), recommendations, and running page-number footer.
  - `backend/app/services/report_service.py`: `get_reports_root`, `resolve_safe_report_path` (path-traversal defense), `generate_report` (`OVERALL`/`ASSET`/`SCAN` with scope/mismatch/RBAC checks & real PostgreSQL data), `list_reports`, `get_report_for_user`, `get_report_download_path`.
  - Routes (registered in `backend/app/routes/__init__.py`): `backend/app/routes/reports.py` (`GET /reports`, `POST /reports/generate`, `GET /reports/{id}`, `GET /reports/{id}/download` with `application/pdf` & `X-Content-Type-Options: nosniff`), `notifications.py` (`GET /notifications`, `PATCH /notifications/read-all`, `GET /notifications/{id}`, `PATCH /notifications/{id}/read`, `DELETE /notifications/{id}`), and append-only `audit_logs.py` (`GET /audit-logs`, `GET /audit-logs/{log_id}`).
- **Event Hooks Wired Into Existing Modules:**
  - `auth.py` (`AUTH_LOGIN_SUCCESS`, `AUTH_LOGIN_FAILED`, `AUTH_LOGOUT`), `user_service.py` (`ADMIN_USER_ROLE_CHANGED`, `ADMIN_USER_STATUS_CHANGED`), `asset_service.py` (`ASSET_CREATED`, `ASSET_UPDATED`, `ASSET_STATUS_CHANGED`, `ASSET_AUTHORIZATION_CHANGED`, `ASSET_DELETED`), `scan_service.py` (`SCAN_STARTED`, `SCAN_CANCELLED`), `scan_tasks.py` (`_safe_notify_and_audit_scan`), `vuln_processing/processor.py` (`VULNERABILITY_DISCOVERED` + `notify_critical_vulnerability`), `vulnerability_service.py` (`VULNERABILITY_VERIFICATION_CHANGED`, `VULNERABILITY_ASSESSMENT_CREATED`), and `remediation_service.py` (`REMEDIATION_CREATED`, `REMEDIATION_UPDATED`, `REMEDIATION_ARCHIVED`, `REMEDIATION_ASSIGNED`, `REMEDIATION_VERIFICATION_STARTED`, `REMEDIATION_VERIFICATION_RESULT`).
- **Frontend UI & Navigation:**
  - Services: `frontend/src/services/reportService.js`, `notificationService.js`, `auditLogService.js`.
  - Pages: `frontend/src/pages/Reports.jsx`, `Notifications.jsx`, `AuditLogs.jsx`.
  - Updated `frontend/src/App.jsx` (`/reports`, `/notifications`, `/audit-logs`) and `frontend/src/layouts/AppShell.jsx` (unlocked nav items, `Phase 8` badge, live unread notification bell polling every 30s).
- **Tests Added:**
  - `backend/tests/test_phase8.py` (4 suites: unauth `401`, PDF `OVERALL`/`ASSET`/`SCAN` + empty/long text/HTML escape/validation/mismatch/RBAC/path traversal, notification triggers/dedup/isolation/read/read-all/delete, audit redaction/events/append-only `405`/RBAC).
  - `frontend/src/tests/Phase8.test.jsx` (3 tests: Reports list/generate/download, Notifications read/read-all/delete, AuditLogs details/filter).

## Phase 8 Audit Fixes Applied

1. **`backend/app/services/auth_service.py` & `backend/app/routes/auth.py`:** `revoke_refresh_token()` now returns the revoked token's `user_id`, so `AUTH_LOGOUT` audit entries accurately attribute `actor_user_id` and `entity_id` (allowing analysts to see their own logout events).
2. **`backend/app/services/report_service.py`:**
   - Rejected `asset_id`/`scan_id` when `report_type == OVERALL` (`400 INVALID_REPORT_SCOPE`) so PDF metadata never misleadingly implies a single-asset scope while aggregating all assets.
   - Aligned `list_reports()` with `get_report_for_user()` using `outerjoin(Asset)` so analysts can also list admin-generated `ASSET` reports belonging to their own assets.
   - Hardened `resolve_safe_report_path()` to reject null bytes (`\x00`) and verify `Path(storage_filename).name == storage_filename`.
3. **`backend/app/services/report_pdf.py`:** Added `_hex_color()` helper converting ReportLab `0x...` `hexval()` output to standard `#RRGGBB` markup.
4. **`frontend/src/pages/Reports.jsx`:** Checked `created?.status === "COMPLETED"` before displaying a success toast; `FAILED` report generations now surface an error banner and toast.
5. **`frontend/src/pages/Notifications.jsx` & `frontend/src/layouts/AppShell.jsx`:** Replaced dead `onUnreadChange` prop with `CustomEvent("vulntrack:notifications-updated")` for instant sidebar/header badge updates, and added out-of-range page recovery when deleting items on page > 1.
6. **`frontend/src/pages/AuditLogs.jsx`:** Added 300ms debounce on `action` input to avoid firing API requests on every keystroke and prevent out-of-order responses.
7. **Regression tests added:** `backend/tests/test_phase8.py` (`INVALID_REPORT_SCOPE`, null-byte path guard, analyst `list_reports` parity, `AUTH_LOGOUT` actor attribution) and `frontend/src/tests/Phase8.test.jsx` (`FAILED` generation error state, `vulntrack:notifications-updated` event dispatch).

## Phase 9 Completed Items

- **Backend Security Hardening:**
  - `backend/app/main.py`: Added HTTP security-headers middleware (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy: camera=(), microphone=(), geolocation=()`, plus `Strict-Transport-Security` in production); updated OpenAPI description to cover Phases 1–9; added fail-fast `validate_production_security()` check in `lifespan()`.
  - `backend/app/utils/config.py` & `backend/.env.example`: Bumped default `app_version` to `1.0.0`; added `validate_production_security()` checking `JWT_SECRET_KEY` (≥32 chars), `DEBUG=false`, `COOKIE_SECURE=true`, and non-wildcard `CORS_ORIGINS` when `APP_ENV=production` (without breaking local dev).
- **Dependency Audit & React Router v7 Migration:**
  - Corrected earlier misattribution: the 10 prior `npm audit` advisories were **not** from Recharts 2.x — they were 4 high-severity **runtime** advisories in `react-router`/`react-router-dom` `6.28.1` plus 6 dev/test-only advisory entries (`vitest`, `@vitest/mocker`, `tinypool`, `esbuild`/`vite`/`vite-node`, `parse5`/`jsdom`).
  - Safely upgraded `react-router-dom` to `7.18.8` (no `npm audit fix --force`, zero breaking code changes needed with React 18.3 + Node 22.13).
  - Verified **`npm audit --omit=dev --audit-level=low` → `found 0 vulnerabilities`**. Remaining 8 advisories (`3 moderate, 2 high, 3 critical`) are strictly dev/test-only and require breaking major upgrades (`vitest@5.x`, `jsdom@29.x`).
  - Verified backend `pip check` → `No broken requirements found.` (`pip-audit` not installed locally).
- **Frontend Performance (`React.lazy` + `Suspense`):**
  - `frontend/src/App.jsx`: Converted all 16 pages to route-based lazy loading with a dark-mode `PageLoader` fallback.
  - Measured build delta: initial JS chunk reduced from **`879.87 kB` (`gzip: 242.39 kB`)** to **`292.19 kB` (`gzip: 98.06 kB`)** (**66.8% raw reduction**, **59.5% gzip reduction**, zero chunk-size warnings). Recharts is isolated inside the lazy `Dashboard` chunk (`413.09 kB`, `gzip: 113.48 kB`).
- **System Status UI:**
  - `frontend/src/pages/SystemStatus.jsx`: Added live **Redis Broker** health card (status, latency, version, PING diagnostic/error) driven directly from `/api/v1/health/ready`, updated summary banner & roadmap accurately (Phases 1–9 `Done`), updated `AppShell.jsx` badge to `Phase 9`.
  - Updated `frontend/src/tests/SystemStatus.test.jsx` (3 tests: healthy API+DB+Redis, DB disconnected, Redis disconnected warning).
- **Docker, CI & Cross-Phase Integration Tests:**
  - `docker-compose.yml`: Passed `REPORTS_DIR: ${REPORTS_DIR:-reports}` to `backend` and `celery-worker` (zero volumes deleted).
  - Created `.github/workflows/ci.yml` (backend `compileall`, `alembic heads`, `pytest -v`; frontend `npm ci`, `npm test`, `npm run build`).
  - Created `backend/tests/test_phase9_integration.py` covering HTTP security headers, `validate_production_security()`, CVSS v4.0 vector rejection (`INVALID_CVSS_VECTOR`), and full chained **Workflows 1–6** across Phases 2–8.
- **Documentation:** Rewrote `README.md` with all 28 requested sections including Mermaid architecture & ER diagrams, production deployment checklist, accurate `npm audit` breakdown, known limitations, and troubleshooting.

## Testing & Verification Results

| Check | Result | Details |
| --- | --- | --- |
| Backend tests (`pytest -v`) | **80 passed / 0 failed (79.29s)** | Phase 1 (5) + Phase 2 (11) + Phase 3 (23) + Phase 4 (6) + Phase 5 (19) + Phase 6 (4) + Phase 7 (5) + Phase 8 (4) + Phase 9 (3) |
| Alembic migration & drift (`0008_phase8_rep_notif_audit`) | **Pass** | `current`, `upgrade head`, and `check` (`No new upgrade operations detected.`) |
| Frontend tests (`npm test` / Vitest) | **30 passed / 0 failed (8.73s)** | 8 files on `react-router-dom@7.18.8`; **zero** React Router v7 warnings |
| Frontend production build (`npm run build`) | **Pass (20.88s)** | `2122 modules`; initial `index-*.js`: **`292.19 kB` (`gzip: 98.06 kB`)** (down from `879.87 kB`!) |
| Runtime dependency audit (`npm audit --omit=dev`) | **Pass — 0 vulnerabilities** | All 4 high-severity `react-router` runtime advisories resolved |
| Full dependency audit (`npm audit --audit-level=low`) | **8 dev/test-only advisories** | `3 moderate, 2 high, 3 critical` (all in `vitest`/`@vitest/mocker`/`tinypool`/`esbuild`/`vite`/`vite-node`/`parse5`/`jsdom`) |
| Docker Compose & live health probes | **Pass** | `compose config --quiet` exit `0`; `postgres`, `redis`, `zap` healthy; live `curl` confirmed `nosniff`, `DENY`, `Referrer-Policy`, `Permissions-Policy` |
| Static security scan (`backend/app`, `frontend/src`) | **Pass** | Zero unsafe HTML/token-storage/exec/placeholder hits (only comment line in `api.js`) |
| OpenAPI endpoint auth coverage | **Pass** | `54/54` protected endpoints require Bearer JWT; only `7` intentionally public endpoints open |
| Static scan (Phase 8 files) | **Pass** | Zero `TODO`/`FIXME`/`XXX`/`NotImplementedError`, zero `dangerouslySetInnerHTML`/`innerHTML`/`localStorage`/`sessionStorage`/`console.log` across all 19 Phase 8 files |
| Live Celery + Redis + ZAP-offline smoke test | **7/7 passed** | Unauth 401, `PENDING` 403, non-owner 403, inactive 400, `POST /scans` 202 `QUEUED`, Celery worker pickup & clean `FAILED` when ZAP offline, `/scans/health` 503 disconnected |
| Live E2E OWASP ZAP 2.17.1 passive scan on Juice Shop | **Pass** | `/scans/health` 200 (`ZAP 2.17.1`, 231 ms), duplicate concurrent scan 409, live progress `5% → 52% → 56% → 60% → 100% COMPLETED`, persisted **18 real raw ZAP alerts** with full `raw_payload` JSON. |
| Live Phase 3 E2E (`http://localhost:5173/api/v1`) | **9/9 passed** | `/health/ready` 200, unauth `/assets` 401, unsafe URLs blocked 400, lab target 201 `PENDING`, dup 409, ownership isolation & self-auth 403, Admin allowlist check, URL change resets `AUTHORIZED` → `PENDING`, status toggle/search/filter/delete 204/404. |

## Phase 2 Audit Fixes Applied

1. **`backend/app/routes/auth.py`:** Narrowed `POST /auth/refresh` exception catch from `except Exception:` to `except AppError:` so transient DB/network errors don't wipe a user's valid refresh cookie.
2. **`backend/app/services/auth_service.py`:** Extracted `_build_refresh_token_record(...)` to remove duplicated `RefreshToken` construction between `issue_session_tokens` and `rotate_refresh_token`; added `commit: bool = True` to `revoke_all_user_sessions`.
3. **`backend/app/services/user_service.py`:** Made password change + session revocation and user deactivation + session revocation single atomic DB transactions.
4. **`frontend/src/contexts/AuthContext.jsx` & `frontend/src/pages/Settings.jsx`:** Fixed redirect race so password-change confirmation banner (`state.message`) displays reliably on `/login`, and fixed inactive account status text color.

## Known Minor Issues (Remaining Limitations)

1. `npm audit --audit-level=low` reports **8 dev/test-only advisories** (`3 moderate, 2 high, 3 critical` in `vitest`, `@vitest/mocker`, `tinypool`, `esbuild`/`vite`/`vite-node`, `parse5`/`jsdom` — NOT Recharts 2.x). Runtime production dependencies have **0 advisories** (`npm audit --omit=dev`). Resolving the dev-only ones requires breaking major upgrades (`vitest@5.x`, `jsdom@29.x`).
2. `pip-audit` is not installed locally (`pip check` passes with zero broken requirements).
3. Starlette logs a deprecation warning preferring `httpx2` with `TestClient`, and Recharts logs a `0×0` container warning in jsdom.
4. `COOKIE_SECURE=false` and `APP_VERSION=0.2.0` remain in local dev `backend/.env` for HTTP `localhost`; config defaults are `APP_VERSION=1.0.0` and production enforces `COOKIE_SECURE=true`, `DEBUG=false`, strong `JWT_SECRET_KEY`, and non-wildcard `CORS_ORIGINS`.
5. CVSS v4.0 vectors are not supported (`cvss.CVSS3` handles CVSS v3.0/v3.1 only; v4.0 vectors are cleanly rejected with `400 INVALID_CVSS_VECTOR`).
6. PDF generation runs synchronously in FastAPI with a 250-row inline table cap (summary counts cover 100% of findings); Celery offloading for very large reports (10k+ findings) is deferred as a future enhancement.
7. `dns_lookup_timeout_seconds` is reserved for future direct scanner HTTP clients.
8. Live Celery worker end-to-end rescan (`PASSED` path on a patched lab target) was verified with automated integration tests; real OWASP Juice Shop lab target remains intentionally unpatched so live scans verify the `FAILED` (still detected) path.

## Final Project Status

- **PHASE 1–9:** COMPLETED
- **FINAL APPLICATION:** VERIFIED
- **TESTING:** PASSED
- **SECURITY AUDIT:** COMPLETED
- **DOCKER DEPLOYMENT:** VERIFIED
- **DOCUMENTATION:** COMPLETED

> Automated verification does **not** constitute production certification or third-party penetration-test certification. Commit and push Phase 9 changes when ready, and wait for explicit approval before adding new features.
