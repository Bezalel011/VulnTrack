# VulnTrack — Intelligent Vulnerability Management Platform

VulnTrack is a modular, enterprise-grade cybersecurity web application for identifying, assessing, prioritizing, monitoring, and remediating vulnerabilities in authorized web applications.

> **Current Status:** Phases 1–5 **complete and verified live** against PostgreSQL 16.16, Redis 7.4.12, Celery 5.7, OWASP ZAP 2.17.1, and isolated OWASP Juice Shop (`63/63` backend tests, `13/13` frontend tests, clean Vite build; 650 real ZAP alerts processed idempotently into 553 deduplicated vulnerabilities). Phase 6 (Dashboard & full Vulnerabilities UI) has not been started yet.

## Architecture Overview

```text
React (Vite + Tailwind + Axios)
        │  /api/v1 (Vite proxy in dev / CORS)
        ▼
FastAPI Backend (/api/v1)
   ├── routes/        (REST API endpoints)
   ├── schemas/       (Pydantic v2 request/response models)
   ├── services/      (Domain/business logic)
   ├── models/        (SQLAlchemy 2.x ORM models — Phase 2+)
   ├── security/      (Argon2, JWT, RBAC, allowlisting, SSRF — Phase 2+)
   ├── database/      (PostgreSQL engine, sessions, Base, Alembic)
   ├── workers/       (Celery background tasks — Phase 4)
   ├── integrations/  (OWASP ZAP API client — Phase 4)
   └── utils/         (Config, logging, exception handling)
        │
        ├──► PostgreSQL 16 (Primary relational store)
        ├──► Redis 7 (Celery broker/result backend — Phase 4)
        └──► OWASP ZAP (Isolated lab network — Phase 4)
```

## Project Structure

```text
VulnTrack/
├── frontend/
│   ├── src/
│   │   ├── assets/
│   │   ├── components/ui/      # Reusable dark-mode UI primitives (Button, Card, Badge)
│   │   ├── components/         # Feature components (StatusCard)
│   │   ├── contexts/           # React contexts (AuthContext in Phase 2)
│   │   ├── hooks/              # Custom hooks (useSystemHealth)
│   │   ├── layouts/            # AppShell (sidebar + header)
│   │   ├── pages/              # SystemStatus (Phase 1)
│   │   ├── services/           # Axios client & API modules
│   │   ├── tests/              # Vitest + React Testing Library tests
│   │   └── utils/              # Tailwind merge & formatters
│   ├── Dockerfile
│   ├── .env.example
│   ├── package.json
│   └── vite.config.js
├── backend/
│   ├── app/
│   │   ├── database/
│   │   ├── integrations/
│   │   ├── models/
│   │   ├── routes/
│   │   ├── schemas/
│   │   ├── security/
│   │   ├── services/
│   │   ├── utils/
│   │   ├── workers/
│   │   └── main.py
│   ├── alembic/
│   ├── tests/
│   ├── alembic.ini
│   ├── Dockerfile
│   ├── .env.example
│   └── requirements.txt
├── docker-compose.yml
├── .env.example
├── DEVELOPMENT_PROGRESS.md
└── README.md
```

## Prerequisites

- **Docker Desktop** (recommended for running PostgreSQL, Redis, backend, frontend, and optional OWASP ZAP / Juice Shop / WebGoat lab targets).
- Or for **local host development**:
  - Python 3.12+ (3.13 tested locally)
  - Node.js 20+ & npm 10+
  - PostgreSQL 16+
  - Redis 7+ (required starting in Phase 4)

## Quick Start (Docker Compose)

1. Copy environment templates and replace placeholder passwords/keys:
   ```bash
   cp .env.example .env
   cp backend/.env.example backend/.env
   cp frontend/.env.example frontend/.env
   ```
2. Start the core stack (PostgreSQL, Redis, FastAPI backend, React frontend):
   ```bash
   docker compose up --build -d
   ```
3. Verify services:
   - Frontend: http://localhost:5173
   - Backend API: http://localhost:8000
   - Swagger UI: http://localhost:8000/docs
   - Liveness: http://localhost:8000/api/v1/health
   - Readiness (PostgreSQL probe): http://localhost:8000/api/v1/health/ready
4. Optional Phase 4 lab profile (starts OWASP ZAP, Juice Shop, and WebGoat on an isolated internal network):
   ```bash
   docker compose --profile lab up -d
   ```

## Local Development (Without Docker)

### Backend
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env   # Configure DATABASE_URL and a strong 64-hex JWT_SECRET_KEY
alembic upgrade head     # Create users & refresh_tokens tables in PostgreSQL
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

Create an initial `ADMIN` account (self-registration always creates `SECURITY_ANALYST`):
```powershell
cd backend
.\.venv\Scripts\python.exe -m app.utils.create_admin
```

### Phase 2 Auth & RBAC Endpoints (`/api/v1`)
- `POST /api/v1/auth/register` — Register a `SECURITY_ANALYST` account (Argon2id hashed password)
- `POST /api/v1/auth/login` — Returns short-lived access JWT + sets `HttpOnly`, `SameSite=Lax` refresh cookie
- `POST /api/v1/auth/refresh` — Rotates refresh cookie (with reuse-attack family revocation) and issues a new access JWT
- `POST /api/v1/auth/logout` — Revokes refresh token in DB and clears cookie
- `GET /api/v1/auth/me` — Retrieve authenticated user profile
- `PUT /api/v1/auth/me` — Update own name or password (revokes sessions on password change)
- `GET /api/v1/users`, `PATCH /api/v1/users/{id}/role`, `PATCH /api/v1/users/{id}/status` — Admin-only RBAC management

### Phase 3 Asset Management & Target Authorization Endpoints (`/api/v1`)
- `POST /api/v1/assets` — Register a new asset (always starts `authorization_status=PENDING`)
- `GET /api/v1/assets` — List assets with search, filters (`environment`, `asset_type`, `criticality`, `authorization_status`, `is_active`), and pagination (owner-only for analysts, all assets for admins)
- `GET /api/v1/assets/{asset_id}` — Retrieve asset details (owner or `ADMIN`)
- `PUT /api/v1/assets/{asset_id}` — Update asset metadata (changing `target_url` resets authorization to `PENDING`)
- `DELETE /api/v1/assets/{asset_id}` — Delete an asset (owner or `ADMIN`)
- `PATCH /api/v1/assets/{asset_id}/status` — Toggle `is_active` status (owner or `ADMIN`)
- `PATCH /api/v1/assets/{asset_id}/authorization` — Admin-only approve/revoke/reset target authorization (enforces `ALLOW_SCAN_TARGETS`)

### Phase 4 Automated Vulnerability Scanning Endpoints (`/api/v1`)
- `GET /api/v1/scans/health` — Authenticated OWASP ZAP connectivity probe
- `POST /api/v1/scans` — Queue an authorized `PASSIVE` or controlled `ACTIVE` scan (`202 Accepted`; prevents duplicate concurrent scans with `409`)
- `GET /api/v1/scans` — Paginated scan history with `asset_id`, `scan_type`, and `status` filters
- `GET /api/v1/scans/{scan_id}` — Detailed scan metadata and preserved raw OWASP ZAP alerts
- `GET /api/v1/scans/{scan_id}/status` — Lightweight status/progress polling endpoint
- `POST /api/v1/scans/{scan_id}/cancel` — Cancel a `QUEUED` or `RUNNING` scan
- `GET /api/v1/scans/{scan_id}/vulnerabilities` — List deduplicated vulnerabilities detected in a scan
- `POST /api/v1/scans/{scan_id}/process` — Idempotently process/reprocess a completed scan's raw alerts

### Phase 5 Vulnerability Detection, Deduplication & CVSS Endpoints (`/api/v1`)
- `GET /api/v1/vulnerabilities` — Paginated list with search and filters (`asset_id`, `severity`, `category`, `verification_status`, `confidence`, `priority`)
- `GET /api/v1/vulnerabilities/{vulnerability_id}` — Full details, explainable risk breakdown, detection/verification/assessment history
- `PATCH /api/v1/vulnerabilities/{vulnerability_id}/verification` — Update verification state (`UNVERIFIED`, `CONFIRMED`, `FALSE_POSITIVE`, `ACCEPTED_RISK`) with history
- `POST /api/v1/vulnerabilities/{vulnerability_id}/assessments` — Submit validated manual CVSS assessment (never overwrites scanner CVSS)
- `GET /api/v1/vulnerabilities/{vulnerability_id}/assessments` — Retrieve full `SCANNER` + `MANUAL` CVSS assessment history

Run the Celery worker locally on Windows:
```powershell
cd backend
.\.venv\Scripts\celery.exe -A app.workers.celery_app worker --loglevel=info --pool=solo
```

Start the isolated OWASP ZAP + Juice Shop lab targets (passing `ZAP_API_KEY` from `backend/.env`):
```powershell
docker compose --env-file backend/.env --profile lab up -d zap juice-shop
```

### Frontend
```powershell
cd frontend
npm install
copy .env.example .env
npm run dev
```

## Running Tests

### Backend (Pytest)
```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest -v
```

### Frontend (Vitest + React Testing Library)
```powershell
cd frontend
npm test
```

## Security Notice

- Never commit `.env` files, secrets, API keys, or credentials.
- Active vulnerability scanning (Phase 4+) is strictly restricted to explicitly authorized and allowlisted lab targets (such as OWASP Juice Shop and OWASP WebGoat).
