# 🔐 Forensic Security — Blockchain Evidence Management Platform

A production-ready, full-stack forensic evidence management system. Built with **Flask**, **React (Vite + TypeScript)**, **MySQL**, and **Ethereum (Ganache + Truffle)**, it enables multi-role digital evidence handling with immutable blockchain audit trails.

---

## 🏗️ Tech Stack

| Layer | Technology |
|---|---|
| **Frontend** | React 18 + TypeScript + Vite, Tailwind CSS, Framer Motion, Lucide Icons |
| **Backend** | Flask 3.0, PyJWT, bcrypt, Flask-Limiter, Flask-CORS |
| **Database** | MySQL (`forensic_db`) |
| **Blockchain** | Ethereum (Ganache), Solidity 0.8.21, Truffle, Web3.py |
| **Auth** | JWT (8h expiry), role-based access control, account lockout |

---

## 👥 User Roles & Portals

| Role | Login URL | Key Features |
|---|---|---|
| **Admin** | `/admin/login` | User approval/rejection, system metrics, audit logs, blockchain viewer |
| **Police** | `/user/login` | Register FIR/crimes, request hospital forensic examination, view case status |
| **Hospital** | `/user/login` | Receive police requests, assign cases to labs, allocate reports to doctors |
| **Lab** | `/user/login` | Upload evidence reports (hash recorded to blockchain), manage assigned cases |
| **Doctor** | `/user/login` | Review and verify lab reports (verification recorded to blockchain) |

---

## 🗂️ Project Structure

```
forensic/
├── app/
│   ├── api/                  # Flask API blueprints (auth, admin, police, hospital, lab, doctor, user)
│   ├── static/uploads/       # Uploaded evidence report files
│   ├── blockchain.py         # Web3 blockchain helper (Ganache + Forensic.sol)
│   ├── config.py             # App config (DB, JWT, Ganache, contract address)
│   ├── db.py                 # MySQL connection manager
│   └── utils.py              # Shared utilities
├── contracts/
│   └── Forensic.sol          # Solidity smart contract for evidence records
├── build/contracts/          # Truffle-compiled contract artifacts (auto-generated)
├── frontend/
│   └── src/
│       ├── pages/
│       │   ├── auth/         # AdminLogin, UserLogin, Register
│       │   ├── admin/        # AdminDashboard
│       │   ├── police/       # PoliceDashboard
│       │   ├── hospital/     # HospitalDashboard
│       │   ├── lab/          # LabDashboard
│       │   └── doctor/       # DoctorDashboard
│       ├── components/       # Sidebar, ProtectedRoute, AnimatedBackground, UI
│       ├── App.tsx           # React Router routes + ProtectedRoute guards
│       └── index.css         # Global design system (dark enterprise theme)
├── migrations/               # Truffle migration scripts
├── schema.sql                # Full MySQL schema + default admin seed data
├── run.py                    # Flask dev server entry point
├── truffle-config.js         # Truffle/Ganache network config (port 7545, Solidity 0.8.21)
├── requirements.txt          # Python dependencies
└── .env                      # Environment variables (DB, JWT secret, contract address)
```

---

## ⚙️ Prerequisites

- **Python 3.10+**
- **Node.js 18+** and **npm**
- **MySQL Server**
- **Ganache** (GUI: [https://trufflesuite.com/ganache](https://trufflesuite.com/ganache) or CLI: `npm install -g ganache`)
- **Truffle** (`npm install -g truffle`)

---

## 🚀 Installation & Setup

### 1. Clone / Navigate to the project

```bash
cd forensic
```

### 2. Set up Python environment

```bash
python -m venv venv

# Windows
venv\Scripts\activate

# macOS / Linux
source venv/bin/activate

pip install -r requirements.txt
```

### 3. Set up the database

Start your MySQL server, then run:

```bash
mysql -u root -p < schema.sql
```

This creates the `forensic_db` database, all tables, and inserts a default admin account.

### 4. Set up the Blockchain (Ganache + Truffle)

1. Start **Ganache** — ensure it runs on `http://127.0.0.1:7545`.
2. Install Node dependencies and compile/deploy the smart contract:

```bash
npm install
npx truffle compile
npx truffle migrate
```

3. Copy the deployed **contract address** from the migration output (e.g., `0xAbc...`).

### 5. Configure environment variables

Edit the `.env` file in the project root:

```env
SECRET_KEY=your_jwt_secret_key
DB_HOST=localhost
DB_USER=root
DB_PASSWORD=your_mysql_password
DB_NAME=forensic_db
GANACHE_URL=http://127.0.0.1:7545
CONTRACT_ADDRESS=0xYourDeployedContractAddress
```

### 6. Install frontend dependencies

```bash
cd frontend
npm install
```

---

## ▶️ Running the Application

### Backend (Flask API — port 5000)

```bash
# From project root, with venv active
python run.py
```

### Frontend (React Dev Server — port 5173)

```bash
cd frontend
npm run dev
```

Open **http://localhost:5173** in your browser.

> The frontend proxies all `/api/*` requests to `http://127.0.0.1:5000` via Vite's dev server config.

---

## 🔑 Default Admin Login

Seeded by `schema.sql`:

| Field | Value |
|---|---|
| Username | `admin` |
| Password | `admin` |
| Login URL | `http://localhost:5173/admin/login` |

> ⚠️ Change the admin password immediately in production.

---

## 🔄 Evidence Workflow

```
Police → registers crime (FIR)
       → requests hospital forensic examination

Hospital → receives request
         → assigns case to a Lab
         → receives completed lab report
         → allocates report to a Doctor for verification

Lab → uploads evidence report file
    → SHA-256 hash + metadata recorded to blockchain (Forensic.sol)

Doctor → reviews allocated report
       → marks as Verified / Rejected
       → verification status recorded to blockchain
       
Admin → approves/rejects new user registrations
      → views full audit log and blockchain ledger
```

---

## 🔒 Security Features

- **JWT authentication** with 8-hour token expiry
- **Role-based access control** via `ProtectedRoute` (React) and middleware (Flask)
- **Account lockout** after repeated failed login attempts (15-minute cooldown)
- **Password hashing** with bcrypt (supports Werkzeug scrypt/pbkdf2 for legacy compatibility)
- **Rate limiting** via Flask-Limiter
- **Immutable blockchain audit trail** — evidence hashes and doctor verifications are permanently stored on-chain

---

## 📡 API Endpoints (Summary)

| Prefix | Module | Description |
|---|---|---|
| `/api/auth/*` | `auth.py` | Login, register, refresh |
| `/api/admin/*` | `admin.py` | Dashboard, user management, audit logs |
| `/api/police/*` | `police.py` | Crime registration, hospital requests |
| `/api/hospital/*` | `hospital.py` | Request management, lab assignment |
| `/api/lab/*` | `lab.py` | Report upload, blockchain record |
| `/api/doctor/*` | `doctor.py` | Report verification, blockchain viewer |
| `/api/user/*` | `user.py` | Profile management |

---

## 🗃️ Database Tables

`login` · `police_station` · `hospital` · `doctor` · `lab` · `crime` · `crime_request` · `allocated_report` · `sessions`

See [`schema.sql`](schema.sql) for full table definitions, constraints, and indexes.

---

## 📦 Python Dependencies

| Package | Version | Purpose |
|---|---|---|
| Flask | 3.0.3 | Web framework |
| mysql-connector-python | 9.0.0 | MySQL driver |
| web3 | 6.20.0 | Ethereum / blockchain integration |
| python-dotenv | 1.0.1 | `.env` file loading |
| Werkzeug | 3.0.3 | Password hashing, WSGI utilities |
| PyJWT | 2.8.0 | JWT token generation & validation |
| Flask-Cors | 4.0.0 | Cross-origin resource sharing |
| bcrypt | 4.1.2 | Password hashing |
| Flask-Limiter | 3.8.0 | Rate limiting |
