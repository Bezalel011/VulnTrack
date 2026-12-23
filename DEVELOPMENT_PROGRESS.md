# VulnTrack — Development Progress

Last updated: 2026-12-22

## Phase Overview

| Phase | Description | Status | Notes |
| --- | --- | --- | --- |
| Phase 1 | Project setup, environment configuration, React, FastAPI, PostgreSQL & Docker | **Complete & Verified** | React ↔ FastAPI ↔ PostgreSQL 16.16 (HTTP 200 ready) and Redis 7.4.12 verified live. `psycopg2` driver mismatch fixed. |
| Phase 2 | Authentication, JWT, Argon2 hashing, roles & protected routes | **Complete, Audited & Verified Live** | Live Alembic migration `0001_phase2_auth` (`alembic check` clean — zero drift); 16/16 backend tests, 6/6 frontend tests, clean Vite build, and full live Analyst + Admin RBAC E2E verified via Vite proxy. |
| Phase 3 | Asset management, ownership & target allowlisting | **Complete, Audited & Verified Live** | Alembic `0002_phase3_assets` upgrade/downgrade/re-upgrade verified (`alembic check` clean); 39/39 backend tests (2.86s), 10/10 frontend tests (3.38s), clean Vite build, and live E2E verified via Vite proxy. |
| Phase 4 | OWASP ZAP integration, Celery & Redis background scan jobs | **Complete & Verified Live** | Alembic `0003_phase4_scans` upgrade/downgrade/re-upgrade (`alembic check` clean); 45/45 backend tests, 13/13 frontend tests, clean Vite build; **live E2E passive OWASP ZAP 2.17.1 scan against isolated `http://juice-shop:3000` completed (`5% → 52% → 56% → 60% → 100%`) persisting 18 real raw alerts!** |
| Phase 5 | Vulnerability parsing, classification, deduplication & CVSS | **Complete & Verified Live** | Alembic `0004_phase5_vulnerabilities` upgrade/downgrade/re-upgrade (`alembic check` clean); **63/63 backend tests**, 13/13 frontend tests, clean Vite build; processed all **650 real Juice Shop `scan_alerts`** into **553 unique vulnerabilities** & **650 detections** (97 cross-scan duplicates merged, 100% idempotent, all `UNVERIFIED`, zero fabricated CVSS). |
| Phase 6 | Frontend dashboard, charts, tables & detail pages | Pending | — |
| Phase 7 | Remediation management, assignments & rescan verification | Pending | — |
| Phase 8 | PDF reports, notifications & audit logging | Pending | — |
| Phase 9 | Full test suite, security audit, Docker verification & final docs | Pending | — |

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

## Testing & Verification Results

| Check | Result | Details |
| --- | --- | --- |
| Backend tests (`pytest -v`) | **63 passed / 0 failed (32.31s)** | Phase 1 (5) + Phase 2 (11) + Phase 3 (23) + Phase 4 (6) + Phase 5 parsing/classification/dedup/CVSS/priority/API (18) |
| Alembic migration & drift check (`0004_phase5_vulnerabilities`) | **Pass** | Verified `upgrade head` → `check` (`No new upgrade operations detected.`) → `downgrade -1` → `upgrade head` live on PostgreSQL 16.16 preserving all `650` `scan_alerts` |
| Live real-alert processing & idempotency (PostgreSQL 16.16) | **Pass (2/2 passes)** | Processed all 3 completed Juice Shop scans (`fb962bfc`: 18, `dd03a9b1`: 77, `9295e22d`: 555) → **553 unique vulnerabilities**, **650 detections** (97 cross-scan duplicates merged). Breakdown: `SECURITY_MISCONFIGURATION` (`191`, MEDIUM), `MISSING_SECURITY_HEADERS` (`182`, MEDIUM), `OTHER` (`180`, INFORMATIONAL). All `UNVERIFIED`, all `cvss=None` (no fabricated scores). Pass 2 created `0` vulns and `0` new detections (**100% idempotent**). |
| Frontend tests (`npm test` / Vitest) | **13 passed / 0 failed (10.44s)** | `SystemStatus` (2) + `Auth` (4) + `Assets` (4) + `Scans` (3) |
| Frontend production build (`npm run build`) | **Pass** | Built `dist/` cleanly in 7.73s (`1670 modules`) |
| Live Celery + Redis + ZAP-offline smoke test | **7/7 passed** | Unauth 401, `PENDING` 403, non-owner 403, inactive 400, `POST /scans` 202 `QUEUED`, Celery worker pickup & clean `FAILED` when ZAP offline, `/scans/health` 503 disconnected |
| Live E2E OWASP ZAP 2.17.1 passive scan on Juice Shop | **Pass** | `/scans/health` 200 (`ZAP 2.17.1`, 231 ms), duplicate concurrent scan 409, live progress `5% → 52% → 56% → 60% → 100% COMPLETED`, persisted **18 real raw ZAP alerts** (CSP header not set, Cross-Domain Misconfiguration, Modern Web Application) with full `raw_payload` JSON. Temp test data cleaned up. |
| Static scan (placeholders / storage / premature ZAP) | **Pass** | Zero `TODO`/`FIXME`/`NotImplementedError`, zero `localStorage`/`sessionStorage` token storage, zero `console.log()`, zero OWASP ZAP execution code in `backend/app` |
| Live Phase 3 E2E (`http://localhost:5173/api/v1`) | **9/9 passed** | `/health/ready` 200, unauth `/assets` 401, unsafe URLs blocked 400 (`ftp://`, IMDS, unallowlisted loopback/private), lab target 201 `PENDING` (`allowlisted=True`), dup 409, ownership isolation & self-auth 403, Admin allowlist check (400 public / 200 lab), URL change resets `AUTHORIZED` → `PENDING`, status toggle/search/filter/delete 204/404. Temporary test users cleaned up. |

## Phase 2 Audit Fixes Applied

1. **`backend/app/routes/auth.py`:** Narrowed `POST /auth/refresh` exception catch from `except Exception:` to `except AppError:` so transient DB/network errors don't wipe a user's valid refresh cookie.
2. **`backend/app/services/auth_service.py`:** Extracted `_build_refresh_token_record(...)` to remove duplicated `RefreshToken` construction between `issue_session_tokens` and `rotate_refresh_token`; added `commit: bool = True` to `revoke_all_user_sessions`.
3. **`backend/app/services/user_service.py`:** Made password change + session revocation and user deactivation + session revocation single atomic DB transactions.
4. **`frontend/src/contexts/AuthContext.jsx` & `frontend/src/pages/Settings.jsx`:** Fixed redirect race so password-change confirmation banner (`state.message`) displays reliably on `/login`, and fixed inactive account status text color.

## Known Minor Issues (Non-Blocking, Tracked for Phase 9)

1. `npm install` reported 10 advisories (mostly transitive deps / Recharts 2.x).
2. Starlette logs a deprecation warning preferring `httpx2` with `TestClient`.
3. React Router v6 logs two v7 future-flag warnings during Vitest runs.
4. `SystemStatus.jsx` displays PostgreSQL status cleanly; the Redis card from the `/health/ready` JSON payload has not been added to the UI yet.
5. `COOKIE_SECURE=false` is used locally for HTTP `localhost`; set `COOKIE_SECURE=true` and `APP_ENV=production` in HTTPS deployments.
| Frontend tests (`npm test` / Vitest) | **6 passed / 0 failed** | 2 `SystemStatus` tests + 4 `Auth` tests (ProtectedRoute redirect, RBAC block, Login submit, Register password confirmation) |
| Frontend production build (`npm run build`) | **Pass** | Built `dist/` cleanly in 8.02s (1,659 modules transformed) |

## Next Steps

1. Optional: Bootstrap an `ADMIN` account using:
   ```powershell
   cd d:\Vulntrack\backend
   .\.venv\Scripts\python.exe -m app.utils.create_admin
   ```
2. Proceed to **Phase 3 (Asset Management, ownership verification, and strict target allowlisting)** upon approval.
3. Tracked hardening items for Phase 9: review `npm` transitive advisories (Recharts 2.x), Starlette `httpx2` test warning, and React Router v7 future flags.
