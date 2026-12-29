# VulnTrack — Intelligent Vulnerability Management Platform

VulnTrack is a full-stack, enterprise-grade cybersecurity web application designed to help security engineers and developers identify, assess, prioritize, monitor, remediate, and report vulnerabilities in explicitly authorized web applications.

> **Project Status:** **Phases 1–9 Completed & Verified** (`80/80` backend pytest, `30/30` frontend Vitest, clean code-split Vite production build, `0` runtime npm advisories via `npm audit --omit=dev`, Alembic head `0008_phase8_rep_notif_audit` verified zero drift). Automated testing does **not** constitute production or third-party penetration-test certification; review known limitations and production deployment hardening before exposing externally.

---

## 1. Problem Statement

Security teams running automated web scanners frequently face raw, noisy, duplicate alerts without ownership isolation, risk prioritization context, remediation tracking, or proof that reported fixes actually resolved the issue.

## 2. Project Objectives

1. Enforce strict authentication, Argon2id password hashing, JWT/HttpOnly cookie sessions, and RBAC.
2. Isolate assets by owner and require explicit admin target authorization + SSRF/allowlist validation before scanning.
3. Run passive and controlled active OWASP ZAP scans asynchronously via Celery and Redis.
4. Normalize, classify, fingerprint, deduplicate, and prioritize scanner alerts without inventing CVSS scores.
5. Track remediation tasks end to end with mandatory rescan verification and immutable archival retention.
6. Provide live SQL-backed dashboard analytics, ReportLab PDF reports, deduplicated notifications, and append-only redacted audit logs.

---

## 3. Key Features

- **Authentication & RBAC (Phase 2):** Argon2id hashing, in-memory short-lived JWT access tokens, rotating HttpOnly refresh cookies with reuse-attack family revocation, rate limiting, `ADMIN` and `SECURITY_ANALYST` roles.
- **Asset Management & Target Authorization (Phase 3):** CRUD, ownership isolation, `PENDING`/`AUTHORIZED`/`REVOKED` lifecycle, authorization reset on URL change, allowlist enforcement, cloud metadata & private-IP SSRF defenses, DNS rebinding protection.
- **Automated OWASP ZAP Scanning (Phase 4):** `PASSIVE` and controlled `ACTIVE` scanning via Celery + Redis, scoped ZAP contexts, cancellation, timeout handling, duplicate concurrent scan guard, verbatim raw alert preservation.
- **Vulnerability Processing & CVSS Prioritization (Phase 5):** Plugin/CWE/OWASP classification, independent severity vs confidence, deterministic SHA-256 fingerprinting, cross-scan deduplication, detection & verification histories, official FIRST.org CVSS v3.0/v3.1 validation, explainable internal 0–100 priority score.
- **Dashboard & Vulnerabilities UI (Phase 6):** Pure SQL-aggregated `/api/v1/dashboard/*` endpoints, responsive Recharts severity chart, asset risk overview, combined server-side search/filters/pagination, escaped technical views, manual CVSS assessment UI.
- **Remediation & Rescan Verification (Phase 7):** Task workflow (`OPEN`, `IN_PROGRESS`, `RESOLVED`, `ACCEPTED_RISK`), mandatory accepted-risk reasons, manual-fix-pending-verification state, coverage-aware `INCONCLUSIVE` outcome, exact same-origin endpoint seeding, regression auto-reopen, **soft-delete archival** preserving comments/history/verifications.
- **PDF Reports, Notifications & Audit Logs (Phase 8):** ReportLab Platypus PDFs (`OVERALL`/`ASSET`/`SCAN`) with XML escaping & path-traversal/null-byte protection; persistent deduplicated notifications with instant live header/sidebar badge sync; append-only audit logs with recursive secret redaction.
- **Hardening, Optimization, CI & Docs (Phase 9):** HTTP security headers middleware, production config validation guard, `react-router-dom@7.18.8` migration (eliminating all 4 high-severity runtime advisories), `React.lazy()` route code splitting (`879.87 kB` → `292.19 kB` initial JS, **66.8% smaller**), live Redis health card on System Status, GitHub Actions CI, cross-phase integration tests.

---

## 4. Architecture Overview

```mermaid
flowchart LR
    UI["React 18 + Vite 6 + Tailwind\n(Lazy Routes + Recharts)"]
    API["FastAPI (/api/v1)\nAuth / RBAC / Headers"]
    DB[("PostgreSQL 16\n(SQLAlchemy + Alembic)")]
    REDIS[("Redis 7\n(Broker & Result Backend)")]
    WORKER["Celery Worker\n(Scan Orchestration)"]
    ZAP["OWASP ZAP 2.17\n(Internal Lab Network)"]
    LAB["Approved Lab Targets\n(Juice Shop / WebGoat)"]

    UI -- "Axios + Bearer JWT + HttpOnly Cookie" --> API
    API -- "ORM / SQL Aggregations" --> DB
    API -- "Health Probe & Task Enqueue" --> REDIS
    API -- "ReportLab PDF Storage" --> PDF["backend/reports/*.pdf"]
    WORKER -- "Consume Tasks" --> REDIS
    WORKER -- "Persist Alerts / Vulns / Verifications / Audits / Notifs" --> DB
    WORKER -- "Scoped REST API (X-ZAP-API-Key)" --> ZAP
    ZAP -- "Isolated Lab Bridge" --> LAB
```

### Database Relationship Overview

```mermaid
erDiagram
    USERS ||--o{ REFRESH_TOKENS : has
    USERS ||--o{ ASSETS : owns
    USERS ||--o{ SCANS : initiates
    USERS ||--o{ NOTIFICATIONS : receives
    USERS ||--o{ AUDIT_LOGS : performs
    USERS ||--o{ REPORTS : requests
    ASSETS ||--o{ SCANS : targets
    ASSETS ||--o{ VULNERABILITIES : contains
    SCANS ||--o{ SCAN_ALERTS : collects
    SCANS ||--o{ VULNERABILITY_DETECTIONS : records
    VULNERABILITIES ||--o{ VULNERABILITY_DETECTIONS : tracked_by
    VULNERABILITIES ||--o{ VULNERABILITY_ASSESSMENTS : scored_by
    VULNERABILITIES ||--o{ VULNERABILITY_VERIFICATION_HISTORY : audited_by
    VULNERABILITIES ||--o{ REMEDIATION_TASKS : remediated_by
    REMEDIATION_TASKS ||--o{ REMEDIATION_COMMENTS : has
    REMEDIATION_TASKS ||--o{ REMEDIATION_HISTORY : logs
    REMEDIATION_TASKS ||--o{ REMEDIATION_VERIFICATIONS : verified_by
    SCANS ||--o{ REMEDIATION_VERIFICATIONS : evidences
```

---

## 5. Technology Stack

- **Frontend:** React 18.3, Vite 6.4, Tailwind CSS 3.4, React Router 7.18 (`react-router-dom`), Axios 1.7, Recharts 2.15, Lucide React
- **Backend:** Python 3.12+ (3.13 verified locally), FastAPI, SQLAlchemy 2.x, Pydantic v2, Alembic, Argon2id (`argon2-cffi`), PyJWT, SlowAPI, `cvss`, ReportLab 4.5, `httpx`
- **Database & Async:** PostgreSQL 16 (`psycopg2-binary`), Redis 7, Celery 5.x
- **Security Scanner:** OWASP ZAP 2.17 (`zaproxy/zap-stable`), isolated OWASP Juice Shop & WebGoat lab targets
- **Testing & CI:** Pytest, Vitest, React Testing Library, GitHub Actions (`.github/workflows/ci.yml`)
- **Deployment:** Docker & Docker Compose

---

## 6. Project Folder Structure

```text
VulnTrack/
├── .github/workflows/ci.yml      # Backend pytest + frontend test/build CI workflow
├── backend/
│   ├── alembic/versions/         # 0001_phase2_auth -> 0008_phase8_rep_notif_audit
│   ├── app/
│   │   ├── database/             # SQLAlchemy Base, PostgreSQL engine, Redis probe
│   │   ├── integrations/         # OWASP ZAP typed API client
│   │   ├── models/               # users, refresh_tokens, assets, scans, vulnerabilities, remediation, reports, notifications, audit_logs
│   │   ├── routes/               # REST API v1 routers (54 protected + 7 public)
│   │   ├── schemas/              # Pydantic v2 request/response contracts
│   │   ├── security/             # Argon2, JWT, RBAC, rate limiter, target allowlist & SSRF validator
│   │   ├── services/             # Domain services, vuln_processing/, report_pdf.py
│   │   ├── utils/                # Config, logging, exception handlers, create_admin CLI
│   │   ├── workers/              # Celery app & scan_tasks.py
│   │   └── main.py               # FastAPI app, CORS, security headers, prod startup guard
│   ├── reports/                  # Gitignored generated PDF files
│   ├── tests/                    # 80 pytest unit & cross-phase integration tests
│   ├── Dockerfile                # Non-root Python 3.12-slim image
│   ├── .env.example
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── components/           # assets/, dashboard/, remediation/, scans/, vulnerabilities/, ui/
│   │   ├── contexts/             # AuthContext (in-memory token + cookie refresh)
│   │   ├── hooks/                # useSystemHealth
│   │   ├── layouts/              # AppShell (sidebar + header + live unread notification bell)
│   │   ├── pages/                # 16 lazy-loaded pages
│   │   ├── services/             # Axios client + resource services
│   │   ├── tests/                # 30 Vitest + React Testing Library tests (8 files)
│   │   └── App.jsx               # Route-based React.lazy + Suspense router
│   ├── Dockerfile
│   ├── .env.example
│   └── package.json
├── docker-compose.yml            # Dev stack + optional --profile lab (ZAP, Juice Shop, WebGoat)
├── .env.example
├── .gitignore
├── DEVELOPMENT_PROGRESS.md
└── README.md
```

---

## 7. Prerequisites

- **Docker Desktop** (with WSL 2 on Windows) — recommended for PostgreSQL, Redis, OWASP ZAP, Juice Shop, and WebGoat.
- **For local host development:** Python 3.12+, Node.js 20+ (22 verified locally), npm 10+, PostgreSQL 16+, Redis 7+.

---

## 8. Installation & Local Development Setup

### A. Environment Setup
Copy templates and replace all placeholder secrets (never commit `.env` files):
```powershell
copy .env.example .env
copy backend\.env.example backend\.env
copy frontend\.env.example frontend\.env
```
Generate strong secrets:
```powershell
python -c "import secrets; print(secrets.token_hex(32))"   # JWT_SECRET_KEY
python -c "import secrets; print(secrets.token_hex(24))"   # ZAP_API_KEY
```

### B. Start Infrastructure (PostgreSQL, Redis & Optional Lab Profile)
```powershell
docker compose up -d postgres redis
# Optional isolated lab targets & OWASP ZAP (pass ZAP_API_KEY from backend/.env):
docker compose --env-file backend\.env --profile lab up -d zap juice-shop
```

### C. Backend Setup, Database Migrations & Admin User
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
alembic upgrade head
alembic current
python -m app.utils.create_admin
```
Start FastAPI:
```powershell
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

### D. Celery Worker Startup
On Windows, Celery requires `--pool=solo` (**restart Celery whenever worker code changes**):
```powershell
cd backend
.\.venv\Scripts\celery.exe -A app.workers.celery_app worker --loglevel=info --pool=solo
```

### E. Frontend Startup
```powershell
cd frontend
npm install
npm run dev
```

Access:
- Frontend UI: `http://localhost:5173`
- Backend API: `http://127.0.0.1:8000`
- Swagger UI: `http://127.0.0.1:8000/docs`
- Liveness: `http://127.0.0.1:8000/api/v1/health`
- Readiness (PostgreSQL + Redis): `http://127.0.0.1:8000/api/v1/health/ready`

---

## 9. Docker Compose Setup & Production Deployment Notes

### Development Stack (`docker-compose.yml`)
```powershell
docker compose config --quiet
docker compose up --build -d
docker compose ps
```
> **Data Safety:** Never run `docker compose down -v` unless you have a verified backup and intend to wipe PostgreSQL/Redis volumes.

### Production Deployment Checklist (Separate from Local Dev)
The default `docker-compose.yml` is tuned for local development (bind-mounted source volumes, `--reload`, `npm run dev`, `COOKIE_SECURE=false`). For production HTTPS deployments:
1. Build and serve the static frontend bundle (`npm run build` → `dist/`) behind a TLS reverse proxy (Nginx/Caddy/Traefik).
2. Remove `--reload` and source bind-mounts from `backend` and `celery-worker`; run behind Gunicorn/Uvicorn workers.
3. Set `APP_ENV=production`, `DEBUG=false`, `COOKIE_SECURE=true`, `COOKIE_SAMESITE=lax` (or `strict`), explicit non-wildcard `CORS_ORIGINS`, strong `JWT_SECRET_KEY` (≥32 chars), strong `POSTGRES_PASSWORD`, and strong `ZAP_API_KEY`. FastAPI's `validate_production_security()` refuses startup if insecure settings are detected in production mode.
4. Keep PostgreSQL, Redis, and OWASP ZAP on private internal networks with no public port exposure.
5. Configure automated backups for `vulntrack_pgdata` and persistent storage/volume mounts for `REPORTS_DIR`.

---

## 10. Running Tests & Audits

```powershell
# Backend tests (80 tests)
cd backend
.\.venv\Scripts\python.exe -m pytest -v

# Database migration drift check
.\.venv\Scripts\alembic.exe current
.\.venv\Scripts\alembic.exe check

# Frontend tests (30 tests, 8 files)
cd ..\frontend
npm test

# Production build (code-split)
npm run build

# Dependency audits (distinguish runtime vs dev-only)
npm audit --omit=dev --audit-level=low
npm audit --audit-level=low
```

---

## 11. API Documentation (`/api/v1`)

All endpoints are documented interactively at `/docs` (OpenAPI 3). Out of 61 routes, **54 enforce Bearer JWT auth** and only **7 are intentionally public** (`/`, `/api/v1/health`, `/api/v1/health/ready`, `/api/v1/auth/{login,logout,refresh,register}`).

- **Auth & Users:** `/auth/{register,login,refresh,logout,me}`, `/users`, `/users/{id}/{role,status}`
- **Assets:** `/assets`, `/assets/{id}`, `/assets/{id}/{status,authorization}`
- **Scans:** `/scans/health`, `/scans`, `/scans/{id}`, `/scans/{id}/{status,cancel,process,vulnerabilities}`
- **Vulnerabilities:** `/vulnerabilities`, `/vulnerabilities/{id}`, `/vulnerabilities/{id}/{verification,assessments}`
- **Dashboard:** `/dashboard/{summary,severity-distribution,recent-scans,recent-vulnerabilities,asset-risk}`
- **Remediation:** `/remediation/summary`, `/remediation/assignees`, `/remediation`, `/remediation/{id}`, `/remediation/{id}/{assign,comments,history,verify,verification}`
- **Reports:** `/reports`, `/reports/generate`, `/reports/{id}`, `/reports/{id}/download`
- **Notifications:** `/notifications`, `/notifications/read-all`, `/notifications/{id}`, `/notifications/{id}/read`
- **Audit Logs (append-only):** `/audit-logs`, `/audit-logs/{id}`

---

## 12. Domain Behavior & Security Details

- **Supported Vulnerability Categories:** `SQL_INJECTION`, `XSS`, `SECURITY_MISCONFIGURATION`, `MISSING_SECURITY_HEADERS`, `INFORMATION_DISCLOSURE`, `AUTHENTICATION`, `OTHER` (unknown alerts are never discarded).
- **CVSS Handling:** Scanner-provided CVSS is preserved verbatim (never fabricated). Manual assessments validate official **CVSS v3.0 / v3.1** vectors via `cvss.CVSS3`. **CVSS v4.0 vectors are explicitly rejected (`400 INVALID_CVSS_VECTOR`)** so they are never misinterpreted with v3 logic. The 0–100 priority score is strictly labeled as an internal ranking metric, not an official CVSS score.
- **OWASP ZAP Integration:** Uses `X-ZAP-API-Key` header, per-origin scoped contexts (`^<origin>(/.*)?$`), conservative rate/duration limits, pre-scan `revalidate_target_before_scan()`, and isolated internal lab networking.
- **Remediation Verification Workflow:** Manual `RESOLVED` transitions are rejected (`400 RESOLUTION_REQUIRES_VERIFICATION`). Analysts can record `Manual Fix Applied (Pending Verification)` while keeping status `IN_PROGRESS`. Rescans seed exact affected same-origin endpoints and block false `PASSED`/`RESOLVED` results via `INCONCLUSIVE` coverage guards. `DELETE` performs soft-delete archival (`deleted_at`), retaining all comments, history, and verification records.
- **PDF Reports:** Generated synchronously with ReportLab Platypus directly from PostgreSQL (XML-escaped text, URL soft-wrap hints, `#RRGGBB` colors, path-traversal/null-byte protection, `application/pdf`, `X-Content-Type-Options: nosniff`). `OVERALL` reports reject `asset_id`/`scan_id` (`400 INVALID_REPORT_SCOPE`).
- **Notifications:** Triggered automatically on critical finding discovery (asset owner + active admins), scan completion, and scan failure (initiating user). Deduplicated on `(user_id, dedup_key)` with instant sidebar/bell badge sync.
- **Audit Logging:** Append-only (`PATCH`/`DELETE` return `405`). Recursively redacts secrets (`password`, `token`, `secret`, `authorization`, `cookie`, `api_key`, etc.) to `[REDACTED]`. Captures `actor_user_id` on logout via revoked refresh token lookup.
- **Security Controls Summary:** Argon2id, in-memory JWT + rotating HttpOnly refresh cookies, refresh reuse detection, SlowAPI rate limiting, strict RBAC & ownership isolation, SSRF/cloud-metadata/DNS-rebinding defenses, HTTP security headers (`nosniff`, `DENY`, `Referrer-Policy`, `Permissions-Policy`, HSTS in production), and zero `dangerouslySetInnerHTML`/`localStorage` token storage.

---

## 13. Known Limitations

1. **Dev/Test-only `npm audit` advisories (8 total: 3 moderate, 2 high, 3 critical):** Runtime production dependencies have **0 vulnerabilities** (`npm audit --omit=dev`). The remaining 8 advisories exist solely inside dev/test packages (`vitest`, `@vitest/mocker`, `tinypool`, `esbuild`/`vite`/`vite-node`, `parse5`/`jsdom`) and require breaking major upgrades (`vitest@5.x`, `jsdom@29.x`).
2. **CVSS v4.0:** Not supported (`cvss.CVSS3` handles v3.0/v3.1 only; v4.0 vectors are rejected cleanly).
3. **Synchronous PDF generation:** Renders inline in FastAPI with a 250-row inline table cap (summary counts still include 100% of findings). Offloading huge exports (10k+ findings) to Celery is a future enhancement.
4. **Local `.env` overrides:** Local development `backend/.env` retains `APP_VERSION=0.2.0` and `COOKIE_SECURE=false` for HTTP `localhost`; config defaults are `APP_VERSION=1.0.0` and production enforces `COOKIE_SECURE=true`.
5. **Minor tooling warnings:** Starlette emits a deprecation warning preferring `httpx2` with `TestClient`, and Recharts emits a `0×0` container warning in jsdom during Vitest runs. `pip-audit` is not installed in the local venv (`pip check` reports zero broken requirements).
6. **Dashboard chunk size:** Recharts lives in the lazy-loaded `Dashboard` chunk (`413.09 kB`, `gzip: 113.48 kB`); initial app shell chunk is `292.19 kB` (`gzip: 98.06 kB`).

---

## 14. Troubleshooting

- **Scan stuck in `QUEUED` / no `Scan Completed` notification:** Start (or restart after code changes) the Celery worker on Windows with `--pool=solo` — Celery does **not** auto-reload like `uvicorn --reload`.
- **`503` on `/api/v1/health/ready`:** Check `docker compose ps` to confirm `vulntrack-postgres` is healthy and verify `DATABASE_URL` in `backend/.env`.
- **Redis shows `Disconnected` on System Status:** Start Redis (`docker compose up -d redis`) and verify `REDIS_URL`.
- **`503` on `/api/v1/scans/health`:** Start ZAP and Juice Shop (`docker compose --env-file backend\.env --profile lab up -d zap juice-shop`) and confirm `ZAP_API_KEY` matches.
- **Asset authorization rejected:** Target origin must be explicitly listed in `ALLOW_SCAN_TARGETS` (and must not be a cloud metadata endpoint).
- **Login works locally on HTTP only when `COOKIE_SECURE=false`:** Set `COOKIE_SECURE=true` only when serving behind HTTPS.
