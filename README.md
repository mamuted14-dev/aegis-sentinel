# Aegis Sentinel

Self-hosted CVE monitoring, patch management, and regulatory compliance platform designed for SMBs and Managed Service Providers (MSPs).

Built with a focus on EU cybersecurity and privacy standards (**GDPR**, **NIS2**, and **Cyber Resilience Act (CRA)**), Aegis Sentinel combines a multi-tenant **FastAPI** backend (`backend/`), a **React** executive dashboard (`frontend/`), and a lightweight outbound-only endpoint agent in **Go** (`agent/`).

## Key Features

- **Multi-Tenant Architecture:** Strict tenant isolation (`tenant_id` scoping) enforced across all API endpoints and database operations.
- **CVE Monitoring & Correlation:** Package inventory collection mapped against public vulnerability feeds (e.g., OSV.dev, NVD, CISA KEV).
- **Safe Remote Patching:** Allowlisted, HMAC-SHA256 signed actions executed without arbitrary shell access, supporting maintenance windows.
- **Fail-Safe Network Containment:** Endpoint isolation rules (`nftables` on Linux / `netsh advfirewall` on Windows) preserving control-plane connectivity to the central server.
- **Immutable Audit Logs:** Append-only audit trail for critical administrative and remediation events to support NIS2 reporting.
- **SBOM & Compliance:** CycloneDX / SPDX Software Bill of Materials generation and GDPR right-to-erasure workflows.
- **Production Hardening:** Short-lived JWTs, Argon2id/Bcrypt password hashing, mandatory TOTP MFA for privileged roles, and strict TLS security headers.

## Architecture & Tech Stack

| Component | Technology | Role |
| :--- | :--- | :--- |
| **Backend API** | FastAPI, Pydantic v2, SQLite / PostgreSQL | Multi-tenant API, auth/MFA, audit logs, CVE correlation |
| **Frontend Dashboard** | React, Vite, Tailwind CSS | Executive UI, compliance reporting, patch approval |
| **Endpoint Agent** | Go (Golang) | Outbound-only pull agent, inventory, signed patch execution |
| **Reverse Proxy** | Caddy or Nginx | HTTPS/TLS termination and HTTP security headers |

## Prerequisites

- Linux server or isolated VM/container running a modern distribution (e.g., Debian 12+)
- Python 3.11+
- Node.js 20+ and npm
- Go 1.22+ (for building the endpoint agent)
- Reverse proxy with TLS certificates for `https://sentinel.example.com`

## Generic Setup Instructions

> Replace placeholders (`<HOST_IP>`, `<LOCAL_PATH>`, `example.com`) with values from your own environment. Never commit `.env` files, private keys, or real network details.

### 1. Clone the Repository

```bash
git clone https://github.com/mamuted14-dev/aegis-sentinel.git
cd <LOCAL_PATH>/aegis-sentinel
```

### 2. Backend (FastAPI)

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

cp .env.example .env
# Edit .env with your own secrets, database path, and allowed origins (e.g., https://sentinel.example.com)

uvicorn app.main:app --host <HOST_IP> --port 8000
```

### 3. Frontend (React + Vite)

```bash
cd frontend
npm ci

cp .env.example .env
# Configure VITE_API_BASE_URL=https://api.example.com (never expose secrets in VITE_* variables)

npm run build
```

### 4. Endpoint Agent (Go)

```bash
cd agent
go build -o bin/aegis-agent .
```

Configure the agent with the HTTPS endpoint URL (`https://api.example.com`) and a short-lived, single-use enrollment token generated from the dashboard.

## Security & Verification Gates

Full security requirements and compliance checklists are documented in [SECURITY_RULES.md](SECURITY_RULES.md) (Portuguese).

Recommended verification checks before each release:

```bash
# Frontend
npm audit --audit-level=high
npx semgrep --config "p/react" --config "p/security-audit" src/

# Backend
pip-audit
bandit -r app/ -ll
npx semgrep --config "p/python" --config "p/fastapi" app/

# Agent (Go)
govulncheck ./...
gosec ./...
```

## Security Policy

Please report vulnerabilities privately to the repository maintainers before disclosing them publicly. Do not include production secrets, client identifiers, or private IP addresses in issues or pull requests.

## License

This project is licensed under the [MIT License](LICENSE).
