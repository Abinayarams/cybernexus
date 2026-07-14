# CyberNexus XDR — Development Guide

## Quick Start

### Prerequisites
- Docker + Docker Compose v2+
- Node.js 20+ (for local frontend dev)
- Python 3.12+ (for local backend dev)

---

## Option 1: Docker Compose (Recommended)

```bash
# 1. Copy environment file
cp .env.example .env

# 2. Generate a secure secret key
python3 -c "import secrets; print(secrets.token_urlsafe(32))"
# → paste into SECRET_KEY in .env

# 3. Launch all services
docker compose up --build

# Platform will be available at:
# Frontend: http://localhost:3000
# Backend API: http://localhost:8000/api/docs
# PostgreSQL: localhost:5432
# Redis: localhost:6379
```

---

## Option 2: Local Development

### Backend

```bash
cd backend
python -m venv venv
source venv/bin/activate     # Linux/macOS
# venv\Scripts\activate      # Windows

pip install -r requirements.txt
cp .env.example .env
# Edit .env with your local DB/Redis connection

# Start PostgreSQL and Redis (via Docker for simplicity)
docker run -d --name cybernexus-pg -e POSTGRES_PASSWORD=cybernexus -e POSTGRES_USER=cybernexus -e POSTGRES_DB=cybernexus -p 5432:5432 postgres:16-alpine
docker run -d --name cybernexus-redis -p 6379:6379 redis:7-alpine

# Apply schema
psql -U cybernexus -d cybernexus -f ../database/schema.sql
psql -U cybernexus -d cybernexus -f ../database/seed.sql

# Start dev server (hot reload)
uvicorn app.main:app --reload --port 8000
```

### Frontend

```bash
cd frontend
npm install
cp .env.local.example .env.local
# Set NEXT_PUBLIC_API_URL=http://localhost:8000

# Start dev server
npm run dev
# → http://localhost:3000
```

---

## Default Credentials

| Field    | Value                     |
|----------|---------------------------|
| Email    | admin@cybernexus.io       |
| Password | Admin@CyberNexus2024!     |
| Role     | Super Administrator       |

---

## Project Structure

```
cybernexus-xdr/
├── backend/                    # FastAPI application
│   ├── app/
│   │   ├── main.py             # Application entry point
│   │   ├── config.py           # Settings (pydantic-settings)
│   │   ├── database.py         # SQLAlchemy async engine
│   │   ├── models/             # SQLAlchemy ORM models
│   │   ├── schemas/            # Pydantic schemas
│   │   ├── routers/            # FastAPI routers (one per module)
│   │   ├── services/           # Business logic services
│   │   ├── ml/                 # ML models (anomaly detection)
│   │   ├── core/               # Security, RBAC utilities
│   │   └── middleware/         # Auth, audit middleware
│   ├── requirements.txt
│   └── Dockerfile
│
├── frontend/                   # Next.js 15 application
│   ├── src/
│   │   ├── app/                # Next.js App Router
│   │   │   ├── (auth)/         # Authentication pages
│   │   │   └── (dashboard)/    # Protected dashboard pages
│   │   ├── components/         # Reusable UI components
│   │   │   ├── layout/         # Sidebar, Header
│   │   │   ├── dashboard/      # Dashboard-specific widgets
│   │   │   └── shared/         # Badges, tables, headers
│   │   ├── lib/                # API client, utilities
│   │   ├── store/              # Zustand state management
│   │   └── types/              # TypeScript type definitions
│   ├── package.json
│   └── Dockerfile
│
├── database/
│   ├── schema.sql              # Full PostgreSQL schema
│   └── seed.sql                # Seed data (roles, frameworks)
│
├── nginx/
│   └── nginx.conf              # Reverse proxy + SSL config
│
└── docker-compose.yml          # Full stack orchestration
```

---

## API Documentation

Available at `http://localhost:8000/api/docs` (Swagger UI) in development mode.

### Authentication

All API endpoints (except `/api/v1/auth/*` and `/api/health`) require a JWT Bearer token:

```
Authorization: Bearer <access_token>
```

### Key Endpoints

| Module          | Base Path                    |
|-----------------|------------------------------|
| Auth            | /api/v1/auth                 |
| Assets          | /api/v1/assets               |
| Vulnerabilities | /api/v1/vulnerabilities      |
| Threats         | /api/v1/threats              |
| Alerts          | /api/v1/alerts               |
| Incidents       | /api/v1/incidents            |
| Evidence        | /api/v1/evidence             |
| Compliance      | /api/v1/compliance           |
| Analytics       | /api/v1/analytics            |
| Audit           | /api/v1/audit                |

---

## User Roles & Permissions

| Role               | Assets | Vulns | Threats | Alerts | Incidents | Evidence | Compliance | Admin |
|--------------------|--------|-------|---------|--------|-----------|----------|------------|-------|
| Super Admin        | RW     | RW    | RW      | RW     | RW        | RW       | RW         | ✓     |
| Security Analyst   | RW     | RW    | RW      | RW     | RW        | RW       | R          | ✗     |
| Incident Manager   | R      | R     | R       | RW     | RW        | RW       | R          | ✗     |
| Compliance Auditor | R      | R     | R       | R      | R         | R        | RW         | ✗     |

---

## Production Deployment

1. Set `ENVIRONMENT=production` in `.env`
2. Configure SSL certificates in `nginx/ssl/`
3. Use strong secrets (SECRET_KEY, POSTGRES_PASSWORD, REDIS_PASSWORD)
4. Set `NEXT_PUBLIC_API_URL` to your actual domain
5. Run `docker compose -f docker-compose.prod.yml up -d`

---

## Modules Overview

| Module                    | Description                                              |
|---------------------------|----------------------------------------------------------|
| Authentication & RBAC     | JWT auth, MFA, role-based access control                |
| Executive Dashboard       | Security score, KPI widgets, trend charts               |
| Asset Management          | Inventory, risk scoring, grouping, ownership            |
| Vulnerability Assessment  | Port scanning, CVE detection, CVSS scoring, scheduling  |
| Threat Intelligence       | IOC management, feed aggregation, watchlist             |
| AI Threat Detection       | Isolation Forest anomaly detection, brute force AI      |
| Alert Management          | Priority queuing, escalation, assignment, lifecycle     |
| Incident Response         | Full PICERL lifecycle, tasks, comments, timeline        |
| Evidence Vault            | SHA-256 verified uploads, chain of custody              |
| Blockchain Integrity      | Tamper-proof evidence hashing with blockchain records   |
| Compliance Center         | ISO 27001, NIST, GDPR, PCI-DSS control tracking        |
| Audit Trail               | Immutable activity logs (no update/delete rules)        |
| Security Analytics        | Trend analysis, attack sources, MTTR, heatmaps         |
| Reporting Engine          | PDF/Excel/CSV export for all modules                    |
