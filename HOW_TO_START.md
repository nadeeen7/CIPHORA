# How to Start CIPHORA

Follow these steps to configure and run the local CIPHORA development stack.

---

## Services Overview

Run these local processes:
1. **PostgreSQL (`ciphora_db`):** Primary relational database (`localhost:5432`).
2. **Ganache (Optional for blockchain):** Local Ethereum RPC (`http://127.0.0.1:7545`, Network ID `5777`, Chain ID `1337`).
3. **Ethers.js Blockchain Adapter (`127.0.0.1:5055`):** Node.js bridge for `Forensic.sol` (Flask also supports subprocess fallback).
4. **Backend API (`127.0.0.1:5000`):** Python Flask REST server (`run.py`).
5. **Frontend (`localhost:5173`):** React + TypeScript + Vite dev server.

---

## Step 1: Configure `.env` & Database Migrations

1. Copy `.env.example` to `.env` in the repository root and set secure random values (`SECRET_KEY` and `CIPHORA_QR_SECRET_KEY` >= 64 hex chars), your PostgreSQL `DATABASE_URL`, and local Ganache settings. Never commit `.env` or `keys/`.
2. Activate your virtual environment and apply PostgreSQL migrations:
   ```powershell
   .\venv\Scripts\activate
   python -m alembic upgrade head
   ```
3. Create an Admin account:
   ```powershell
   python create_admin.py <admin_username> <strong_admin_password>
   ```

---

## Step 2: Start the Services

Open terminals in `<project-root>`:

1. **Blockchain Adapter (optional when Ganache is active):**
   ```powershell
   npm run adapter
   ```
2. **Flask Backend (`http://127.0.0.1:5000`):**
   ```powershell
   .\venv\Scripts\activate
   python run.py
   ```
3. **React Frontend (`http://localhost:5173`):**
   ```powershell
   cd frontend
   npm run dev
   ```

Alternatively on Windows, inspect and use `start_servers.bat` for quick multi-terminal local startup after configuring `.env`.

---

## Available Portals

| Portal | URL | Intended Users |
|---|---|---|
| **Staff & Officer Login** | `http://localhost:5173/user/login` | Police, Hospital, Doctor & Laboratory accounts |
| **Admin Login** | `http://localhost:5173/admin/login` | System Administrators |
| **Register New Account** | `http://localhost:5173/register` | New user registration (requires Admin approval) |
| **Verify a Court Dossier** | `http://localhost:5173/verify-exhibit` | Public judicial verification (no login required) |

---

## Troubleshooting

- **Port `5000` or `5173` already in use:** Stop the existing background Python or Vite process and restart.
- **Database connection failure:** Confirm the PostgreSQL service is running on `localhost:5432`, `ciphora_db` exists, and `DATABASE_URL` in `.env` is valid.
- **Ganache offline:** CIPHORA continues saving evidence, hashes, examinations, custody transfers, and dossiers in PostgreSQL while reporting blockchain health accurately as offline until Ganache reconnects.
