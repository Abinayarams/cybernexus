# CyberNexus XDR

**Enterprise-grade Extended Detection and Response Platform**

AI-powered cybersecurity platform for centralized threat detection, vulnerability management, incident response, digital forensics, compliance monitoring, and security analytics — all in a single ecosystem.

---

## Tech Stack

| Layer | Technology |
|---|---|
| Frontend | Next.js 15, TypeScript, Tailwind CSS, Framer Motion, Recharts |
| Backend | FastAPI, Python 3.12, SQLAlchemy (async) |
| Database | PostgreSQL 16 |
| Cache | Redis 7 |
| Auth | JWT + Refresh Tokens + TOTP MFA |
| ML | Scikit-learn (Isolation Forest, Random Forest) |
| Infra | Docker, Docker Compose, Nginx |

---

## Prerequisites

Make sure the following are installed on your machine:

- [Docker Desktop](https://www.docker.com/products/docker-desktop/) (includes Docker Compose)
- [Node.js 20+](https://nodejs.org/) — only needed for local frontend dev
- [Python 3.12+](https://www.python.org/) — only needed for local backend dev
- [Git](https://git-scm.com/)

---

## Running with Docker Compose (Recommended)

This launches the entire stack — PostgreSQL, Redis, FastAPI backend, Next.js frontend, and Nginx — in one command.

### Step 1 — Clone and enter the project

```bash
git clone <your-repo-url> cybernexus-xdr
cd cybernexus-xdr
```

### Step 2 — Create your environment file

```bash
cp .env.example .env
```

### Step 3 — Generate a secure secret key

```bash
# On Linux / macOS
python3 -c "import secrets; print(secrets.token_urlsafe(32))"

# On Windows (PowerShell)
python -c "import secrets; print(secrets.token_urlsafe(32))"
```

Copy the output and paste it as the value of `SECRET_KEY` in your `.env` file.

### Step 4 — Build and start all services

```bash
docker compose up --build
```

To run in the background (detached mode):

```bash
docker compose up --build -d
```

### Step 5 — Access the platform

| Service | URL |
|---|---|
| Frontend (UI) | http://localhost:3000 |
| Backend API | http://localhost:8000 |
| API Docs (Swagger) | http://localhost:8000/api/docs |
| API Docs (ReDoc) | http://localhost:8000/api/redoc |
| Health Check | http://localhost:8000/api/health |

### Default Login Credentials

```
Email    : admin@cybernexus.io
Password : Admin@CyberNexus2024!
Role     : Super Administrator
```

---

## Running Locally (Without Docker)

Use this for active development with hot reload.

### Backend Setup

```bash
# Navigate to the backend directory
cd backend

# Create a virtual environment
python -m venv venv

# Activate the virtual environment
# On Linux / macOS:
source venv/bin/activate
# On Windows (Command Prompt):
venv\Scripts\activate
# On Windows (PowerShell):
.\venv\Scripts\Activate.ps1

# Install Python dependencies
pip install -r requirements.txt

# Copy and edit environment variables
cp .env.example .env
```

Edit `backend/.env` and set:
```
DATABASE_URL=postgresql+asyncpg://cybernexus:cybernexus@localhost:5432/cybernexus
REDIS_URL=redis://localhost:6379/0
SECRET_KEY=<your-generated-key>
```

Start PostgreSQL and Redis using Docker (simplest way):

```bash
# Start PostgreSQL
docker run -d \
  --name cybernexus-postgres \
  -e POSTGRES_DB=cybernexus \
  -e POSTGRES_USER=cybernexus \
  -e POSTGRES_PASSWORD=cybernexus \
  -p 5432:5432 \
  postgres:16-alpine

# Start Redis
docker run -d \
  --name cybernexus-redis \
  -p 6379:6379 \
  redis:7-alpine
```

Apply the database schema and seed data:

```bash
# Apply schema
docker exec -i cybernexus-postgres psql -U cybernexus -d cybernexus < ../database/schema.sql

# Apply seed data
docker exec -i cybernexus-postgres psql -U cybernexus -d cybernexus < ../database/seed.sql
```

Start the FastAPI development server with hot reload:

```bash
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

---

### Frontend Setup

Open a new terminal:

```bash
# Navigate to the frontend directory
cd frontend

# Install Node.js dependencies
npm install

# Create local environment file
cp .env.local.example .env.local
```

Edit `frontend/.env.local`:
```
NEXT_PUBLIC_API_URL=http://localhost:8000
```

Start the Next.js development server:

```bash
npm run dev
```

Frontend runs at: http://localhost:3000

---

## Useful Docker Commands

```bash
# View running containers
docker compose ps

# View logs for all services
docker compose logs

# View logs for a specific service (backend, frontend, postgres, redis, nginx)
docker compose logs backend
docker compose logs frontend
docker compose logs postgres

# Follow live logs
docker compose logs -f backend

# Stop all services
docker compose down

# Stop and remove volumes (deletes database data)
docker compose down -v

# Rebuild a single service after code change
docker compose up --build backend

# Restart a specific service
docker compose restart backend

# Execute a command inside the backend container
docker compose exec backend bash

# Open a PostgreSQL shell
docker compose exec postgres psql -U cybernexus -d cybernexus

# Open a Redis shell
docker compose exec redis redis-cli
```

---

## Database Commands

```bash
# Connect to the database
docker compose exec postgres psql -U cybernexus -d cybernexus

# List all tables
\dt

# Describe a specific table
\d users
\d alerts
\d incidents

# Exit psql
\q

# Manually apply schema (if needed)
docker compose exec -T postgres psql -U cybernexus -d cybernexus < database/schema.sql

# Manually apply seed data
docker compose exec -T postgres psql -U cybernexus -d cybernexus < database/seed.sql
```

---

## Environment Variables Reference

Copy `.env.example` to `.env` and update the values below:

```bash
# ─── Database
POSTGRES_DB=cybernexus
POSTGRES_USER=cybernexus
POSTGRES_PASSWORD=change_me_in_production   # CHANGE THIS

# ─── Redis
REDIS_PASSWORD=change_redis_password        # CHANGE THIS

# ─── Auth
SECRET_KEY=generate-a-256-bit-secret-key   # CHANGE THIS (use python command above)
ALGORITHM=HS256
ACCESS_TOKEN_EXPIRE_MINUTES=30
REFRESH_TOKEN_EXPIRE_DAYS=7

# ─── Environment
ENVIRONMENT=development                     # Set to "production" for prod
CORS_ORIGINS=http://localhost:3000

# ─── Frontend
NEXT_PUBLIC_API_URL=http://localhost:8000

# ─── Email (optional - for password reset)
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USER=your@email.com
SMTP_PASSWORD=your-app-password
SMTP_FROM=noreply@cybernexus.io

# ─── Threat Intel APIs (optional)
VIRUSTOTAL_API_KEY=your-key
ABUSEIPDB_API_KEY=your-key

# ─── File Storage
UPLOAD_DIR=/app/uploads
MAX_UPLOAD_SIZE_MB=100
```

---

## Project Structure

```
cybernexus-xdr/
│
├── .env.example                        # Environment variable template
├── docker-compose.yml                  # Full stack orchestration
├── README.md                           # This file
├── DEVELOPMENT.md                      # Extended developer guide
│
├── nginx/
│   └── nginx.conf                      # Reverse proxy + SSL configuration
│
├── database/
│   ├── schema.sql                      # PostgreSQL schema (18 tables, 17 ENUMs)
│   └── seed.sql                        # Default roles, frameworks, threat feeds
│
├── backend/                            # FastAPI application
│   ├── Dockerfile
│   ├── requirements.txt
│   ├── .env.example
│   └── app/
│       ├── main.py                     # App entry point, middleware, router registration
│       ├── config.py                   # Settings (pydantic-settings)
│       ├── database.py                 # Async SQLAlchemy engine
│       ├── core/
│       │   ├── security.py             # JWT, hashing, token utilities
│       │   └── rbac.py                 # Role-based permission definitions
│       ├── middleware/
│       │   └── auth_middleware.py      # JWT validation, role guards
│       ├── models/                     # SQLAlchemy ORM models
│       │   ├── user.py                 # Users, refresh tokens, API keys
│       │   ├── asset.py                # Assets, asset groups
│       │   ├── vulnerability.py        # Vulnerabilities, scans
│       │   ├── threat.py               # Threats, feeds, IOC watchlist, detection events
│       │   ├── alert.py                # Alerts, alert comments
│       │   ├── incident.py             # Incidents, comments, tasks
│       │   ├── evidence.py             # Evidence, evidence logs
│       │   ├── blockchain.py           # Blockchain integrity records
│       │   ├── compliance.py           # Frameworks, controls, reports
│       │   ├── audit.py                # Immutable audit logs
│       │   ├── notification.py         # User notifications
│       │   └── report.py              # Generated reports
│       ├── routers/                    # FastAPI route handlers
│       │   ├── auth.py                 # Login, register, refresh, MFA
│       │   ├── assets.py               # Asset CRUD + stats
│       │   ├── vulnerabilities.py      # Vulns + scan management
│       │   ├── threats.py              # Threats + IOC + feeds
│       │   ├── alerts.py               # Alert lifecycle + escalation
│       │   ├── incidents.py            # Incident PICERL + tasks + comments
│       │   ├── evidence.py             # Upload, verify, chain of custody
│       │   ├── compliance.py           # Framework controls + scoring
│       │   ├── analytics.py            # Dashboard + trend + distribution data
│       │   └── audit.py                # Immutable audit log queries
│       ├── services/
│       │   └── scan_service.py         # nmap scanner + simulated vulnerability scan
│       └── ml/
│           └── anomaly_detector.py     # Isolation Forest + Brute Force detector
│
└── frontend/                           # Next.js 15 application
    ├── Dockerfile
    ├── package.json
    ├── next.config.ts
    ├── tailwind.config.ts
    ├── tsconfig.json
    └── src/
        ├── app/
        │   ├── layout.tsx              # Root layout (Inter font, Toaster)
        │   ├── page.tsx                # Redirects to /dashboard
        │   ├── globals.css             # Tailwind base + custom components
        │   ├── (auth)/                 # Auth route group (no sidebar)
        │   │   ├── login/page.tsx
        │   │   ├── register/page.tsx
        │   │   └── forgot-password/page.tsx
        │   └── (dashboard)/            # Protected route group
        │       ├── layout.tsx          # Auth guard + sidebar layout
        │       ├── dashboard/page.tsx  # Executive dashboard
        │       ├── assets/page.tsx
        │       ├── vulnerabilities/page.tsx
        │       ├── threats/page.tsx
        │       ├── alerts/page.tsx
        │       ├── incidents/page.tsx
        │       ├── evidence/page.tsx
        │       ├── compliance/page.tsx
        │       ├── analytics/page.tsx
        │       ├── reports/page.tsx
        │       └── settings/page.tsx
        ├── components/
        │   ├── layout/
        │   │   ├── sidebar.tsx         # Navigation sidebar with role-aware links
        │   │   └── header.tsx          # Top header with search + notifications
        │   ├── dashboard/
        │   │   ├── metric-card.tsx     # Animated KPI card with trend indicator
        │   │   └── security-score.tsx  # Circular score gauge
        │   └── shared/
        │       ├── severity-badge.tsx  # Severity + status color-coded badges
        │       └── page-header.tsx     # Consistent page titles + action slots
        ├── lib/
        │   ├── api.ts                  # Axios client with JWT auto-refresh
        │   └── utils.ts                # Date, formatting, color utilities
        ├── store/
        │   └── auth-store.ts           # Zustand auth state with localStorage persistence
        └── types/
            └── index.ts                # Full TypeScript types for all entities
```

---

## User Roles & Permissions

| Role | Assets | Vulns | Threats | Alerts | Incidents | Evidence | Compliance | Admin |
|---|---|---|---|---|---|---|---|---|
| Super Admin | R/W | R/W | R/W | R/W | R/W | R/W | R/W | Yes |
| Security Analyst | R/W | R/W | R/W | R/W | R/W | R/W | Read | No |
| Incident Manager | Read | Read | Read | R/W | R/W | R/W | Read | No |
| Compliance Auditor | Read | Read | Read | Read | Read | Read | R/W | No |

---

## Platform Modules

| Module | Description |
|---|---|
| Authentication & RBAC | JWT login, MFA (TOTP), password reset, 4-role access control |
| Executive Dashboard | Real-time security score, KPI widgets, threat trends, vulnerability charts |
| Asset Management | Full inventory with risk scoring, criticality classification, grouping |
| Vulnerability Assessment | Port scanning (nmap), CVE detection, CVSS scoring, scan scheduling |
| Threat Intelligence | IOC watchlist, threat feed aggregation, category/severity tracking |
| AI Threat Detection | Isolation Forest anomaly detection, brute force pattern detection |
| Alert Center | Priority queuing (Critical/High/Medium/Low), escalation, acknowledgment |
| Incident Response | Full PICERL lifecycle, task management, timeline, comments |
| Evidence Vault | SHA-256 verified uploads, chain of custody, blockchain anchoring |
| Blockchain Integrity | Tamper-proof hash chain — detects evidence modification |
| Compliance Center | ISO 27001, NIST CSF, GDPR, PCI-DSS control tracking with scoring |
| Audit Trail | Immutable activity log — PostgreSQL rules prevent update/delete |
| Security Analytics | MTTR, attack sources, incident timelines, vulnerability distribution |
| Reporting Engine | PDF/Excel/CSV report generation for all modules |

---

## API Reference

Interactive API documentation is available at:

- **Swagger UI** — http://localhost:8000/api/docs
- **ReDoc** — http://localhost:8000/api/redoc

All endpoints (except auth and health) require a Bearer token:

```
Authorization: Bearer <your_access_token>
```

| Module | Base Endpoint |
|---|---|
| Auth | `POST /api/v1/auth/login` |
| Assets | `GET /api/v1/assets` |
| Vulnerabilities | `GET /api/v1/vulnerabilities` |
| Scans | `POST /api/v1/vulnerabilities/scans` |
| Threats | `GET /api/v1/threats` |
| IOC Watchlist | `GET /api/v1/threats/ioc/watchlist` |
| Alerts | `GET /api/v1/alerts` |
| Incidents | `GET /api/v1/incidents` |
| Evidence | `POST /api/v1/evidence/upload` |
| Compliance | `GET /api/v1/compliance/frameworks` |
| Analytics | `GET /api/v1/analytics/dashboard` |
| Audit Logs | `GET /api/v1/audit/logs` |
| Health | `GET /api/health` |

---

## Troubleshooting

**Port already in use**
```bash
# Find what is using the port (e.g. 8000)
# On Windows:
netstat -ano | findstr :8000

# On Linux / macOS:
lsof -i :8000

# Stop the conflicting process or change the port in docker-compose.yml
```

**Database connection refused**
```bash
# Check if postgres container is healthy
docker compose ps postgres

# View postgres logs
docker compose logs postgres

# Restart postgres
docker compose restart postgres
```

**Frontend cannot reach backend**
```bash
# Check NEXT_PUBLIC_API_URL in your .env file
# Make sure backend is running
docker compose ps backend
docker compose logs backend

# Test the health endpoint directly
curl http://localhost:8000/api/health
```

**Permission denied on uploads folder**
```bash
# Fix permissions inside the backend container
docker compose exec backend chmod -R 777 /app/uploads
```

**Schema not applied / tables missing**
```bash
# Manually re-apply the schema
docker compose exec -T postgres psql -U cybernexus -d cybernexus < database/schema.sql
docker compose exec -T postgres psql -U cybernexus -d cybernexus < database/seed.sql
```

**Rebuild everything from scratch**
```bash
# Stop all containers and remove volumes
docker compose down -v

# Remove all cached images
docker compose build --no-cache

# Start fresh
docker compose up
```

---

## Production Checklist

Before going to production, make sure to:

- [ ] Change `POSTGRES_PASSWORD` to a strong password
- [ ] Change `REDIS_PASSWORD` to a strong password
- [ ] Set `SECRET_KEY` to a randomly generated 256-bit key
- [ ] Set `ENVIRONMENT=production`
- [ ] Set `NEXT_PUBLIC_API_URL` to your actual domain
- [ ] Set `CORS_ORIGINS` to your actual frontend domain
- [ ] Place SSL certificate files in `nginx/ssl/cert.pem` and `nginx/ssl/key.pem`
- [ ] Configure SMTP credentials for password reset emails
- [ ] Disable Swagger docs (already disabled when `ENVIRONMENT=production`)
- [ ] Set up regular PostgreSQL backups

---

## License

This project is proprietary enterprise software. All rights reserved.

---

*Built with Next.js 15 · FastAPI · PostgreSQL · Docker*
