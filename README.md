# CIPHORA — Every Trace Matters

**Digital Forensic Evidence Integrity, Chain-of-Custody, Examination, and Judicial Verification Platform**

CIPHORA is a multi-role digital forensic evidence management platform connecting **Police**, **Hospitals**, **Medical Doctors**, **Forensic Laboratories**, **Administrators**, and **Public Verifiers**. It preserves SHA-256 evidence baselines, enforces dual-authorization custody handshakes, coordinates medical and lab examinations, optionally anchors exhibit hashes on a local Ethereum smart contract, and supports 5-plane cryptographic court dossier verification.

> For a complete beginner-friendly walkthrough, feature/workflow matrices, and system comparison, see [`docs/PROJECT_DESCRIPTION.md`](docs/PROJECT_DESCRIPTION.md).

---

## Quick Overview & Objectives

- **Problem Addressed:** Fragmented spreadsheets, unlinked agency systems, unverified handoffs, and silent report overwrites make proving evidence integrity and reconstructing chain of custody difficult.
- **Core Capabilities:**
  - **5 Role-Based Dashboards:** Admin (`/admin/dashboard`), Police (`/police/dashboard`), Hospital (`/hospital/dashboard`), Doctor (`/doctor/dashboard`), and Laboratory (`/lab/dashboard`).
  - **Public Verification Portal (`/verify-exhibit`):** Unauthenticated 5-plane verification by dossier number, uploaded PDF, or QR (`CQRF`) token + PDF Judicial Verification Certificate.
  - **Integrity & Custody:** Automatic SHA-256/MD5 intake hashing, blocked `/static/uploads/*` HTTP access (`403`), tokenized dual-authorization custody handshakes, Admin transfer recovery, and a 7-vector continuity engine.
  - **Forensic & Clinical Workflows:** Laboratory examinations with repeat reproducibility comparisons (`forensic_examinations`), Hospital doctor assignment/reassignment, Ed25519-signed Doctor medical reports, Hospital acknowledgement/versioned corrections, and station-scoped forwarding to Police.
  - **Court Dossiers & Security:** Admin-only single/multi-exhibit `CASE_BUNDLE` dossiers (`0011` versioning, `409` duplicate lock, RFC 6962 Merkle proofs, Ed25519 signatures, revocation), anti-enumeration auth, global case-insensitive email uniqueness, rate limiting, and audit logs.

---

## Portals & Evidence Lifecycle

| Role / Portal | URL | Primary Functions |
|---|---|---|
| **Administrator** | `/admin/login` -> `/admin/dashboard` | Approvals, user/doctor/hospital/lab/department management, custody oversight & recovery approvals, audit logs, telemetry, Court Dossier issuance/versioning/revocation, federation & Merkle proofs. |
| **Police** | `/user/login` -> `/police/dashboard` | FIR/case registration, evidence intake + SHA-256 baseline, custody handshakes, Ganache hash anchoring, lab/continuity views, Hospital-forwarded medical reports (`/api/police/medical-reports/*`). *(No Court Dossier access.)* |
| **Hospital** | `/user/login` -> `/hospital/dashboard` | Medical evidence intake, affiliated Doctor assignment/reassignment, findings review/acknowledgement/versioned correction, authorized Police report forwarding, evidence handover. |
| **Doctor** | `/user/login` -> `/doctor/dashboard` | Assignment accept/decline, evidence review confirmation, clinical exam drafts/verification, Ed25519 report signing & Hospital submission, conditional custody return. |
| **Laboratory** | `/user/login` -> `/lab/dashboard` | 6-step intake wizard, custody handshakes, SHA-256 checks, structured lab examinations, repeat runs & reproducibility comparisons. |
| **Public** | `/verify-exhibit` | 5-plane dossier verification (reference, PDF upload, or QR scan) with Option A PII redaction and verification certificates. |

**Workflow Summary:** `Police FIR & Evidence Intake (SHA-256)` -> `(Optional) Ganache Hash Anchor` -> `Dual-Auth Custody Handshake` -> `Hospital -> Doctor Medical Report -> Hospital Acknowledge/Forward -> Police` and/or `Lab Examination & Reproducibility` -> `Admin Court Dossier Issuance (v1 -> v2+)` -> `Public 5-Plane Verification`.

---

# Technology Stack

| Layer | Technology | Purpose |
|---|---|---|
| Frontend | React 19, TypeScript ~6.0, Vite 8.2, Tailwind CSS v4 | User interface and dashboards |
| Backend | Python 3.13 (3.10+), Flask 3.0.3 | API, business logic and authentication |
| Database | PostgreSQL 18 | Store users, evidence metadata, custody records and forensic data |
| ORM | SQLAlchemy 2.0+ | Database operations and models |
| Migrations | Alembic 1.20+ | Database schema version management |
| Blockchain | Solidity 0.8.21, Ganache | Smart contract and local blockchain network |
| Blockchain Integration | Ethers.js 5.8 (`ethers@^5.8.0`) | Communicate with smart contract and blockchain |
| Blockchain Adapter | Node.js | Connect Flask backend with Ethers.js |
| Security | PyJWT, SHA-256, Ed25519 (`cryptography`), bcrypt, RBAC | Authentication, integrity and access control |

### Frontend
React and TypeScript provide the user interface for the Admin, Police, Hospital, Doctor and Laboratory dashboards, along with the public verification portal (`frontend/src/`).

### Backend
Python and Flask handle authentication, API requests across 13 REST blueprints (`app/api/`), business logic (`app/services/`), permissions, PDF/QR generation, and communication between system modules.

### Database
PostgreSQL (`ciphora_db`) stores application records across 25 SQLAlchemy tables, including users, departments, evidence metadata, forensic reports, custody information, examinations, audit logs, and dossier records.

### Blockchain
Solidity smart contracts (`contracts/Forensic.sol`) and Ganache provide the local Ethereum blockchain environment (`127.0.0.1:7545`, Network ID `5777`, Chain ID `1337`) for evidence SHA-256 anchoring and verification. Complete evidence files remain on local filesystem storage—never on-chain.

### Blockchain Integration
Ethers.js 5.8 communicates with the deployed smart contract through a localhost Node.js adapter (`blockchain-adapter/` on `127.0.0.1:5055` or subprocess fallback), accessed by `BlockchainHelper` in Flask (`app/blockchain.py`) without native Python `web3` C-extension dependencies.

### Security
JWT-based authentication, server-enforced role-based access control, ownership/BOLA checks, global case-insensitive email uniqueness, SHA-256 hashing, Ed25519 cryptographic signatures, RFC 6962 Merkle proofs, upload validation, rate limiting, and audit logging support system security and accountability.

---

## System Architecture

```mermaid
flowchart LR
    UI["React + Vite Frontend<br/>(localhost:5173)"] -->|"/api/* (Vite Proxy)"| API["Flask Backend API<br/>(127.0.0.1:5000)"]
    API -->|"SQLAlchemy + Psycopg 3"| PG[("PostgreSQL 18<br/>(ciphora_db)")]
    API -->|"Verified Files & Keys"| FS["app/static/uploads/, keys/"]
    API -->|"HTTP 127.0.0.1:5055 / Subprocess"| ADA["Node.js + Ethers.js 5.8<br/>(blockchain-adapter/)"]
    ADA -->|"JSON-RPC 127.0.0.1:7545"| GAN["Local Ganache<br/>(Forensic.sol)"]
```

**Database Schema (`alembic` `0001` -> `0011`):** `login`, `departments`, `police_station`, `hospital`, `doctor`, `lab`, `sessions`, `crime`, `forensic_report_request`, `hosplaballocation`, `report`, `allocated_report`, `reports_verified`, `chain_of_custody`, `custody_transfers`, `custody_recovery_requests`, `forensic_examinations`, `examination_corrections`, `forensic_dossiers`, `forensic_dossier_exhibits`, `merkle_notarization_batches`, `anomalies`, `anomaly_reviews`, `audit_logs`, `notifications`.

---

## Setup & Startup (Windows)

### 1. Environment Configuration (`.env`)
Copy `.env.example` to `.env` and populate placeholders (never commit `.env` or `keys/`):

```ini
SECRET_KEY=<at-least-64-hex-characters>
DATABASE_URL=postgresql+psycopg://<pg_user>:<pg_password>@localhost:5432/ciphora_db
GANACHE_URL=http://127.0.0.1:7545
CONTRACT_ADDRESS=<deployed-Forensic-contract-address>
CIPHORA_EXPECTED_NETWORK_ID=5777
CIPHORA_BC_ADAPTER_PORT=5055
CIPHORA_BC_ADAPTER_URL=http://127.0.0.1:5055
CIPHORA_BC_ADAPTER_MODE=auto
UPLOAD_FOLDER=app/static/uploads
CIPHORA_KMS_PROVIDER=local
CIPHORA_DEFAULT_SIGNING_KEY_ID=ciphora-ed25519-2026-v1
CIPHORA_KEYS_DIR=keys
CIPHORA_QR_SECRET_KEY=<64-hex-characters>
```

Provision `ciphora-ed25519-2026-v1.key` / `.pub` under `keys/` and `keys/public/` (or set `CIPHORA_ALLOW_EPHEMERAL_KEYS=1` strictly for temporary dev sessions).

### 2. Install Dependencies & Migrate DB
```powershell
python -m venv venv
.\venv\Scripts\activate
pip install -r requirements.txt
npm install
cd frontend; npm install; cd ..

python -m alembic upgrade head
python create_admin.py <admin_username> <strong_admin_password>
```
*(Use `python -m alembic` on Windows environments where `alembic.exe` is restricted by Application Control.)*

### 3. Blockchain & Application Startup
Start **Ganache** on `http://127.0.0.1:7545` (Network `5777`, Chain `1337`). Compile/deploy only if initializing a fresh local contract (`npm run compile; npm run migrate`), then start services in separate terminals (or `start_servers.bat`):

```powershell
# Terminal 1: Blockchain Adapter (127.0.0.1:5055)
npm run adapter

# Terminal 2: Flask API (127.0.0.1:5000)
.\venv\Scripts\activate
python run.py

# Terminal 3: React Frontend (localhost:5173)
cd frontend
npm run dev
```

### 4. Testing
```powershell
# Full backend & isolated SQLite/PG test suite
python -m pytest --tb=short -q tests/

# Frontend lint and production build
cd frontend
npm run lint
npm run build
```

---

## Project Structure

```text
forensic/
├── alembic/                 # Migrations 0001 -> 0011
├── app/
│   ├── api/                 # 13 Flask REST blueprints
│   ├── models/              # 25 SQLAlchemy ORM models
│   ├── services/            # Integrity, KMS/Ed25519, PDF/QR, Merkle, continuity, custody, doctor
│   ├── static/uploads/      # Evidence & dossier artifacts (HTTP public access -> 403)
│   ├── __init__.py          # App factory, CORS, CSP/headers, upload barrier
│   ├── blockchain.py        # Ethers.js adapter facade
│   ├── config.py            # Config & fail-closed production secret validation
│   └── database.py          # Engine & session isolation management
├── blockchain-adapter/      # Node.js Ethers.js 5.8 server, engine & CLI
├── config/                  # Federation agency & KMS YAML configs
├── contracts/               # Solidity 0.8.21 Forensic.sol
├── docs/
│   ├── migrations/          # Reference SQL (0009)
│   └── PROJECT_DESCRIPTION.md
├── frontend/src/            # React/TS pages, role dashboards, components & utils
├── keys/                    # Ed25519 signing keys (Git-ignored)
├── tests/                   # Automated backend & isolated PostgreSQL test suites
├── alembic.ini / run.py / create_admin.py / package.json / requirements.txt
```

---

## Limitations, Future Work & Project Status

- **Integrity vs. Truth / Admissibility:** Blockchain anchoring verifies SHA-256 data integrity against the contract record, **not** factual truth of evidence; Ed25519 signatures alone do **not** guarantee legal admissibility.
- **Development Environment Scope:** Local Ganache (`127.0.0.1:7545`) is for local development—not production deployment. Ganache GUI persistence verification remains pending, and full interactive 5-dashboard Chrome UI testing was blocked by an inactive Chrome remote-debugging port (`DevToolsActivePort` missing).
- **Known UI / Legacy Gaps:** Static/read-only Admin/Lab tabs (`roles`, `settings`, `toolchains`, `kms`, `anomalies`, `federation` requests), `EvidenceContinuitySection` defaulting to report ID `50` without exhibit props, `HospitalDashboard` standalone handover reject URL (`/handshake/reject` vs `/handshake/:code/reject`), legacy first-row fallbacks in `get_station_id` / `get_lab_id`, and `CIPHORA_QR_PREVIOUS_SECRET_KEYS` retention for historical PDF QR verification after secret rotation.
- **Future Enhancements:** Institutional EVM network, Vault/HSM production KMS, interactive federation request UI, external forensic tool parsers, and CI browser E2E testing.
- **Verified Project Status:** Backend targeted tests (`tests/test_auth_security.py`, `tests/test_public_verify.py`, `tests/test_ethers_blockchain_adapter.py`, `tests/test_admin_user_management_part_b.py`), Frontend `oxlint` (`0` errors) and Vite production build (`847ms`) passing; Primary PostgreSQL migrated to `0011_dossier_versioning`.
