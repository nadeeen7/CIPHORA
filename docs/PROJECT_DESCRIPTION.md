# CIPHORA — Every Trace Matters
## Complete System Description & Functional Guide

---

## 1. Introduction

**CIPHORA — Every Trace Matters** is a web-based digital forensic evidence management and verification system. It is designed to help Police Stations, Hospitals, Medical Doctors, Forensic Laboratories, System Administrators, and Public Judicial Verifiers handle digital and medico-legal evidence inside one structured, accountable platform.

In a forensic investigation, collecting a file or physical exhibit is only the beginning. The item must be logged carefully, protected against accidental or intentional changes, passed between authorized custodians with proof of handoff, examined by qualified specialists, and sometimes packaged for court review. CIPHORA coordinates these steps in software while keeping an auditable digital trail for every action.

This document explains CIPHORA in straightforward language for first-time readers, academic evaluators, project demonstrators, and future developers. Everything described here reflects the **actual implemented source code** in this repository.

---

## 2. Why This Project?

In many real-world and legacy investigative workflows, handling digital and clinical forensic evidence still involves disconnected systems: spreadsheets, shared folders, paper registers, email attachments, and separate hospital or laboratory software. Those fragmented practices lead to recurring problems:

1. **Evidence integrity concerns:** If a disk image, document, or photo is copied across computers without a cryptographic fingerprint (hash), it is hard to prove later that the file was not corrupted or altered.
2. **Difficulty tracking evidence movement:** When an exhibit passes from Police to a Hospital or Forensic Laboratory, manual logs can lose track of who currently holds custody or whether a recipient actually verified the item upon arrival.
3. **Fragmented cross-department communication:** Police officers, hospital administrators, doctors, and lab analysts operate in separate organizations. Without shared status tracking, medical reports or lab findings are delayed or duplicated.
4. **Limited accountability:** Generic shared logins or unlogged file downloads make it difficult to verify who accessed, modified, or submitted a report and when.
5. **Hard-to-verify tampering:** If someone alters an evidence file or a generated PDF report after submission, plain database flags alone do not always make tampering obvious.
6. **Maintenance of forensic history:** Rewriting records in place destroys audit history. Corrections to lab findings, medical observations, or court dossiers need structured versioning rather than silent overwrites.

**How CIPHORA helps (without claiming complete elimination):**  
CIPHORA reduces these risks by hashing evidence with SHA-256 at registration, enforcing dual-authorization custody transfers, separating custody ownership from examination progress, preserving immutable original findings alongside formal correction versions, logging security and workflow events to an audit table, optionally anchoring SHA-256 hashes on a local Ethereum blockchain (`Ganache`), and signing court dossiers with Ed25519 digital signatures. Technical controls still rely on disciplined human procedures, physical seal handling, and secure server operations, so software alone does not eliminate human or physical-world risks.

---

## 3. What Is CIPHORA?

CIPHORA is a **multi-role full-stack web application** combining:
- A **React + TypeScript web interface** tailored to five institutional portals plus a public verification portal.
- A **Python Flask backend API** enforcing authentication, role permissions, file checks, cryptographic hashing/signing, and audit trails.
- A **PostgreSQL relational database (`ciphora_db`)** storing structured records across 25 tables managed with Alembic schema migrations.
- A **local Ethereum smart contract (`Forensic.sol`) on Ganache** accessed through a **Node.js Ethers.js adapter** to anchor SHA-256 evidence digests and verify them independently.

Think of CIPHORA as a controlled digital chain-of-custody ledger and workspace: each participating organization sees only the cases, exhibits, and tools relevant to its official duties.

---

## 4. What Exactly Are We Providing?

Based strictly on the verified codebase, CIPHORA delivers the following working capabilities:

- **Role-Based Web Portals:** Five authenticated institutional dashboards (Admin, Police, Hospital, Doctor, Laboratory) plus an unauthenticated Public Verification Portal (`/verify-exhibit`).
- **Digital Evidence Registration & Integrity Verification:** Automatic SHA-256 and MD5 baseline calculation at upload, magic-byte/extension safety filtering, blocked direct `/static/uploads/*` public URLs, and on-demand integrity verification against disk, database, and blockchain.
- **Chain-of-Custody & Dual-Authorization Handshakes:** Chronological `chain_of_custody` tracking, tokenized custody handoffs (`custody_transfers`) with accept/acknowledge/reject/cancel and expiration handling, plus an Admin recovery approval workflow (`custody_recovery_requests`).
- **Forensic Laboratory Examination Workflows:** Tool/OS/methodology/parameter capture, evidence baseline checks prior to examination, immutable completed exams with logged corrections, and repeat reproducibility comparisons.
- **Hospital & Doctor Medical Forensic Workflows:** Strict hospital-to-doctor isolation, doctor assignment and mandatory-reason reassignment, clinical evidence review confirmation, examination drafts/verification, Ed25519-signed medical report submission, Hospital acknowledgement/versioned corrections, and authorized forwarding to Police Stations.
- **Blockchain-Backed Evidence Anchoring:** Optional anchoring of `(report_id, sha256Hash, caseRef, filename)` to `Forensic.sol` via a localhost Node.js Ethers.js v5.8.0 adapter, with live network/contract health diagnostics and honest offline degradation.
- **Court Dossier Management & Versioning:** Admin-only single-exhibit and multi-exhibit (`CASE_BUNDLE`) court dossiers featuring deterministic canonical manifests, RFC 6962 Merkle proofs, Ed25519 signatures, QR (`CQRF`) tokens, PDF generation, formal correction requests, `NEW_VERSION_DRAFT` superseding, JSON-LD federation exports, and formal revocation.
- **Public Verification Capabilities:** Unauthenticated 5-plane verification by dossier number, uploaded PDF, or QR code, with PII redaction and downloadable PDF verification certificates.
- **Security & Accountability Mechanisms:** Brute-force lockout, scrypt/bcrypt password hashing, generic anti-enumeration login errors, global case-insensitive email uniqueness, ownership/BOLA API guards, security headers, rate limiting, notifications, and audit logs.

---

## 5. User Roles and Dashboard Explanation

CIPHORA divides access across **five authenticated institutional roles** and **unauthenticated public verifiers**. Account registrations (`/register`) require Admin approval before login is permitted.

### A. Admin Dashboard (`/admin/dashboard`)

System Administrators govern platform users, institutional associations, oversight telemetry, security audits, and court dossier issuance.

**Actual Implemented Features:**
1. **Dashboard Overview & Analytics (`dashboard`):**
   - Displays summary KPIs (total non-admin users, pending approvals, registered cases, evidence reports, verified reports) and an SVG activity timeline with `7d`, `14d`, `30d`, and `all` time windows (`/api/admin/dashboard`, `/api/admin/analytics`).
   - Lists pending registrations directly for quick inspection, approval, or rejection.
2. **User Management (`users`):**
   - Searches and filters all platform accounts (`all`, `pending`, `active`, `suspended`, `Role Matrix`), inspects full user details (`/api/admin/users/:id/details`), creates/edits user metadata (`/api/admin/users`), approves/rejects applicants, activates/deactivates accounts, resets passwords, and links doctors/labs to hospitals.
   - Prevents duplicate emails globally using case-insensitive normalization (`LOWER(TRIM(email))`) while preserving legacy grandfathered test records safely.
3. **Medical Officers Management (`doctors`):**
   - Dedicated view of Doctor accounts showing approval status, account status, department, and linked hospital, with actions to associate/change hospital affiliation (`/api/admin/doctors/:id/associate-hospital`), approve/reject, or activate/deactivate.
4. **Staff & Departments (`agencies`):**
   - Summarizes registered users grouped by role and institutional entities (Hospitals, Labs, Police Stations), manages the canonical department catalog (`GET/POST/PATCH /api/admin/departments`), and supports viewing/editing staff profiles.
5. **Custody Transfers & Transfer Recovery (`transfers`, `recovery`):**
   - Monitors all multi-agency custody handshakes across the platform (`GET /api/admin/transfers`) with Admin reject/cancel oversight controls.
   - Reviews officer requests to reinstate cancelled/expired transfers (`GET /api/admin/custody/recovery-requests`), featuring a 7-point verification checklist before approving or rejecting (`/approve`, `/reject`).
6. **Evidence Overview (`evidence`):**
   - Lists evidence items from `/api/admin/reports` (partially hardcodes a `"Secured"` status badge and fallback display fields when optional metadata is missing).
7. **Court Dossiers (`dossiers`):**
   - Admin-only module (`CourtDossierSection.tsx`) to draft, edit, and issue single-exhibit or multi-exhibit `CASE_BUNDLE` dossiers (`/api/evidence/dossiers`, `/api/evidence/cases/:id/dossier/issue`).
   - Enforces duplicate issuance prevention (`409 Conflict`), displays centered QR codes, runs 5-plane verification, requests corrections (`/request-correction`), creates superseding `v2+` drafts (`/new-version`), exports PDFs/JSON-LD, and revokes dossiers (`/revoke`).
8. **Federation & Remote Audit (`federation`):**
   - Inspects peer federation agency public keys (`/api/federation/agencies`), verifies RFC 6962 Merkle batches and inclusion proofs (`/api/federation/merkle/*`), exports JSON-LD packages (`/api/federation/export/:dossier`), and views incoming federation exchange requests (note: the requests table is currently read-only in the UI).
9. **Examinations, Continuity & Anomalies (`examinations`, `continuity`, `anomalies`):**
   - Views system-wide forensic examinations (`ForensicExaminationSection`), continuity findings/timelines (`EvidenceContinuitySection` — note: Admin omits exhibit-list props so continuity defaults to report ID `50`), and anomaly alerts (read-only list in `anomalies` tab).
10. **System Telemetry, KMS/Vault & Audit Logs (`telemetry`, `kms`, `audit`):**
    - Monitors live PostgreSQL, KMS Ed25519 keyring, and Ganache blockchain status (`/api/admin/kms/health`) and browses server-paginated, filterable security and activity audit logs (`/api/admin/audit-logs`).
    - *Note:* The `roles` and `settings` tabs display static reference cards describing system policies and RBAC rules rather than editable server toggles, and the `kms` tab is read-only.

**Restrictions:** Admins govern system oversight, user approvals, custody recovery, and court dossiers, rather than acting as investigating officers, clinical doctors, or laboratory examiners.

---

### B. Police Dashboard (`/police/dashboard`)

Police Officers initiate cases, register evidence at intake, track custody transfers, anchor evidence hashes on-chain, and receive reviewed medical reports from Hospitals.

**Actual Implemented Features:**
1. **Dashboard Overview (`dashboard`):** Shows active case count, evidence items, active incoming/outgoing pending transfers, and continuity findings, plus recent FIRs and quick-action navigation (`/api/police/dashboard`).
2. **Cases / FIR Management (`cases`):** Registers new criminal cases/FIRs (`POST /api/police/cases`) with crime type, FIR number, incident venue details, and date; inspects linked exhibits per case.
3. **Evidence Registration & Verification (`evidence`):**
   - Registers physical or digital exhibits against a case (`POST /api/police/evidence`), generating SHA-256 and MD5 baselines and logging initial `COLLECTION`.
   - Allows copying SHA-256 hashes, inspecting custody timelines (`/api/evidence/:id/custody`), initiating transfers (`CustodyHandshakeModal`), downloading integrity-checked evidence (`/api/evidence/download/:id`), and anchoring hashes to Ganache (`/api/evidence/:id/anchor`).
4. **Custody Transfer (`custody`):** Initiates dual-authorization handshakes to Hospitals or Laboratories, accepts/receives incoming transfers, rejects or cancels pending handshakes, and submits recovery requests (`/api/evidence/custody/handshakes`).
5. **Received Medical Reports (`medical-reports`):**
   - Dedicated workspace scoped strictly to FIRs belonging to the officer's Police Station (`GET /api/police/medical-reports`).
   - Allows marking forwarded reports as received (`POST /receive`), logging investigative review remarks (`POST /review`), reading forwarding history, and downloading authorized PDF copies (`GET /download?format=pdf`). Original doctor findings remain immutable.
6. **Examinations, Continuity & Completed Reports (`examinations`, `continuity`, `reports`):**
   - Inspects completed lab forensic examination reports and JSON attestations (`/api/examinations`), and views evidence continuity timelines/findings (note: `EvidenceContinuitySection` defaults to report ID `50` when rendered here without exhibit props).

**Restrictions:** Police can only access cases and medical reports belonging to their own Police Station. **Court Dossier endpoints and routes are strictly forbidden (`403 Forbidden`) for Police accounts**, and `/police/dossiers` UI paths redirect back to `/police/dashboard`.

---

### C. Hospital Dashboard (`/hospital/dashboard`)

Hospitals receive medico-legal cases and exhibits, allocate affiliated doctors, review and acknowledge submitted clinical findings, and forward finalized reports to authorized Police Stations.

**Actual Implemented Features:**
1. **Hospital Overview (`dashboard`):** Summarizes pending/completed transfers, doctor assignments, custody items, and recent hospital activity (`/api/hospital/dashboard`), plus a clear banner when blockchain anchoring is offline.
2. **Medical Evidence (`evidence`):**
   - Registers medical exhibits (`POST /api/hospital/evidence`) and displays evidence held in custody (`GET /api/hospital/evidence`).
   - Enforces assignment-state row buttons so duplicate assignments cannot occur accidentally:
     - `NOT_ASSIGNED` / `CANCELLED` -> **Assign Doctor**
     - `ASSIGNED` / `ACCEPTED` -> **View Assignment**
     - `IN_PROGRESS` -> **View Exam**
     - `REPORT_SUBMITTED` -> **Review Findings**
     - `COMPLETED` -> **View Report**
     - `DECLINED` -> **Reassign Doctor**
   - Supports formal doctor reassignment (`POST /api/hospital/reassign-doctor`) with a mandatory reason while preserving prior assignment history.
3. **Examination Records & Medical Report Forwarding (`examinations`):**
   - Lists doctor examination orders (`GET /api/hospital/examinations`).
   - Allows Hospital Admins to review findings, acknowledge submitted reports (`POST /api/hospital/examinations/:id/review`), issue formal versioned corrections preserving the original doctor report (`/correction`), select an authorized Police Station linked to the FIR (`/police-recipients`), and forward reports to Police (`/forward`) with confirmation and duplicate-forward protection.
4. **Evidence Handover (`handover`), Custody Continuity (`continuity`) & Activity History (`history`):**
   - Manages incoming/outgoing custody handshakes (`CustodyHandshakeModal` works via `/handshake/:code/reject`, though the standalone reject button in the `handover` tab currently targets `/handshake/reject`), streams exhibit custody timelines (`/api/continuity/timeline/:id`), and searches hospital audit trails (`/api/hospital/audit-trail`).
   - Includes bottom sidebar `Logout` matching Police UX.

**Relationship with Doctor Dashboard:** Only Doctors whose accounts are `approved`, active, and explicitly linked to the Hospital's `hospital_id` appear in the Hospital's doctor allocation dropdown. Once allocated, the order appears in that Doctor's dashboard; once the Doctor submits a signed report, the Hospital can review, acknowledge, formally version-correct if needed, and forward it to Police.

---

### D. Doctor Dashboard (`/doctor/dashboard`)

Doctors (Medical Examiners) review assigned cases, inspect clinical/medico-legal exhibits, document structured findings, digitally sign reports, and submit them to their affiliating Hospital.

**Actual Implemented Features:**
1. **Dashboard Overview & Assignments (`dashboard`, `assignments`):** Lists active and historical assignments (`GET /api/doctor/dashboard`, `/api/doctor/assignments`). Doctors can accept (`POST /accept`) or decline (`POST /decline` with mandatory reason).
2. **Evidence Review (`review`):** Displays case background, exhibit metadata, lab summary context, and full chronological custody history (`/api/doctor/assignments/:id/review`), requiring explicit review confirmation (`/review/confirm`) before examination.
3. **Medical Examination Workspace (`examinations`):** Starts structured examinations (`/start`), saves clinical drafts (`save-draft`), runs verification checks (`verify`), and allows returning verified drafts back to draft prior to finalization (`return-to-draft`).
4. **Medical Reports & Digital Signing (`reports`):** Finalizes immutable report versions (`POST /finalize`), generates **Ed25519 digital signatures** (`POST /sign`), verifies existing signatures (`GET /verify-signature`), and formally submits reports to the assigning Hospital (`POST /submit`).
5. **Conditional Custody Transfers (`handover`), History (`history`) & Notifications (`notifications`):**
   - The `Evidence Transfers` tab appears automatically only when a Doctor actually holds physical/custodial transfers, letting them accept incoming handshakes or return evidence strictly back to their affiliating Hospital (`POST /api/doctor/custody-return/:report_id`).
   - Reviews historical assignments and manages notifications.

**Restrictions:** Strict per-doctor and per-hospital isolation (`get_doctor_context` has no cross-doctor fallback). Doctors cannot access evidence assigned to other doctors or unaffiliated hospitals, and reassigned/inactive allocations lose examination permissions.

---

### E. Laboratory Dashboard (`/lab/dashboard`)

Forensic Laboratories receive exhibits via custody handshakes, verify file integrity, conduct technical examinations, log reproducibility metadata, and record findings.

**Actual Implemented Features:**
1. **Lab Overview (`dashboard`):** Shows assigned evidence count, examinations run, reproducibility metrics, recent examinations, and quick shortcuts (`GET /api/lab/dashboard`).
2. **Assigned Evidence (`assigned`):**
   - Displays exhibits assigned to the lab or accepted via custody transfers (`Custody Status` and `Examination Status` kept strictly separate).
   - Provides category/status/search filters, inspection modals (loading continuity timeline + prior examinations), custody handover (`CustodyHandshakeModal`), and direct launch into examinations when the lab holds active custody.
3. **6-Step Evidence Intake Wizard (`intake`):** Registers laboratory-intaked exhibits against existing or checked FIRs (`GET /api/lab/cases`, `check-fir`, `POST /api/lab/intake`).
4. **Forensic Examinations & Reproducibility (`examinations`, `reproducibility`):**
   - Registers and completes examinations (`ForensicExaminationSection`), records methodology/tool/OS/JSON config/output hashes, registers linked repeat runs (`/repeat`), and compares runs side-by-side (`/api/examinations/reproducibility/compare/:orig/:repeat`). *(Note: the reproducibility screen header says "7-Factor Deterministic Verification Matrix" while displaying 8 tiles.)*
5. **Custody Handshakes (`handshakes`) & Examination History (`history`):** Manages dual-auth transfers, searches historical records, and copies SHA-256 digests.
6. **Toolchains & Environment (`toolchains`):** Displays a static reference list of forensic tools (Autopsy, FTK Imager, X-Ways) rather than dynamic DB configuration; actual per-exam tool versions are captured per examination record.

---

## 6. Public Verification Portal (`/verify-exhibit`)

The Public Verification Portal is an unauthenticated judicial verification interface independent of internal agency dashboards.

**What Public Users Can Do:**
1. **Verify by Dossier Reference (`/dossiers/<dossier_number>/verify`):** Enter or open a dossier number (such as via `/verify-exhibit/:dossierNumber`) to view verification results.
2. **Verify Uploaded Court Dossier PDF (`/dossiers/verify-upload`):** Upload a PDF court dossier file; the server extracts embedded metadata and verifies whether the uploaded PDF matches the stored cryptographic artifact hash (`PDF_EXHIBIT_TAMPERED` if even 1 byte changed).
3. **Verify by QR / `CQRF` Reference (`/verify/<public_reference>`):** Scan a dossier QR code via live device camera (`jsQR`), upload a QR image, or paste a `CQRF` HMAC-SHA256 token.
4. **Inspect 5 Verification Planes & Download Judicial Certificate (`/certificate`):** Inspect status across Digital Signature, Manifest & Artifact Digest (including RFC 6962 Merkle proofs), Database Sync & Revocation State (`REVOKED` is flagged immediately and marks `overall_authentic: false`), Physical Evidence Baseline (when verified locally), and Blockchain Anchor Consensus, then download a ReportLab PDF Judicial Verification Certificate reflecting the honest verdict (`VERIFIED`, `REVOKED`, or `FAILED`).

**What Public Users Cannot Access:** Under **Option A Judicial Redaction** (`public_serialization.py`), personal officer usernames, internal file paths, database primary IDs (`dossier_id`, `report_id`), raw medical examination notes, unissued drafts (`DRAFT`, `NEW_VERSION_DRAFT`), and non-dossier case files are hidden.

---

## 7. Complete Evidence Lifecycle

CIPHORA supports flexible workflows depending on whether an exhibit requires medical evaluation, laboratory analysis, blockchain anchoring, or judicial packaging:

1. **[Required] Case / FIR Registration:** Police registers a criminal case (`crime`) under their Police Station.
2. **[Required] Evidence Intake & Baseline Hashing:** Authorized staff (Police, Hospital, or Lab) uploads or registers an exhibit. CIPHORA validates the file, stores it securely on disk, calculates SHA-256 + MD5 hashes, creates the `report` row, and logs `COLLECTION` in `chain_of_custody`.
3. **[Optional] Blockchain Anchoring:** An authorized officer anchors the report ID and SHA-256 baseline on `Forensic.sol` (Ganache), storing `blockchain_tx_hash` and `blockchain_block_number`.
4. **[Optional / Inter-Agency] Dual-Authorization Custody Transfer:** Custodian initiates a timed handshake transfer to a Hospital or Lab. The recipient claims/accepts the transfer after verifying the SHA-256 baseline. Cancelled or expired transfers can follow the Admin-approved recovery flow.
5. **[Optional — Medical Path] Hospital Assignment & Doctor Examination:**
   - Hospital allocates an approved affiliated Doctor.
   - Doctor accepts, reviews evidence context, conducts clinical evaluation, saves drafts, verifies, finalizes, signs with Ed25519, and submits the report to Hospital.
   - Hospital reviews findings, acknowledges (or creates a formal correction version), and forwards the report to the authorized Police Station.
   - Police marks the medical report received, records review notes, and can download an authorized PDF copy.
6. **[Optional — Laboratory Path] Technical Forensic Examination:**
   - Lab accepts custody and registers an examination specifying tools, methodology, OS, and parameters.
   - Upon completion, findings and output artifact hashes lock; repeat examinations can verify reproducibility.
7. **[Optional] Integrity & Continuity Review:** Authorized roles verify evidence against disk + blockchain and review chronological custody timelines and continuity findings.
8. **[Optional — Judicial Packaging] Admin Court Dossier Issuance:** An Administrator creates and issues a single-exhibit or multi-exhibit `CASE_BUNDLE` dossier (Ed25519 signature, RFC 6962 Merkle proofs, PDF, QR token), supporting later formal corrections/new versions (`v2+`) or revocation.
9. **[Optional] Public Verification:** Courts, defense counsel, or citizens verify issued dossiers publicly at `/verify-exhibit`.

---

## 8. Blockchain Integration

CIPHORA uses Ethereum blockchain technology selectively as an **independent tamper-evident hash registry**:

- **Why blockchain is used:** Database records are controlled by the hosting institution. Anchoring a SHA-256 fingerprint on a smart contract provides an append-only external checkpoint so later modifications in database hashes or files can be detected if compared against the chain.
- **What SHA-256 represents:** A deterministic 64-character hexadecimal mathematical digest of every byte in an evidence file. Changing a single character or bit produces a completely different SHA-256 hash.
- **Three-Layer Storage Separation:**
  1. **Filesystem (`app/static/uploads/`, `dossiers/`):** Stores the actual uploaded evidence files and court PDFs.
  2. **PostgreSQL (`ciphora_db`):** Stores structured case metadata, users, custody events, examination records, audit trails, and manifests.
  3. **Smart Contract (`contracts/Forensic.sol` on Ganache):** Stores only `fileid`, `sha256Hash`, `caseRef`, `filename`, `registrar` address, `blockNumber`, and `timestamp`. **Complete evidence files are never uploaded onto the blockchain.**
- **How Flask communicates with Ganache:** Rather than Python `web3` (whose native `bitarray` C extension is blocked by Windows Application Control policies), Flask's `BlockchainHelper` sends scoped requests over localhost (`127.0.0.1:5055` HTTP or Node.js subprocess fallback) to `blockchain-adapter/`, which uses **Ethers.js v5.8.0** to talk JSON-RPC to Ganache (`127.0.0.1:7545`, Network ID `5777`, Chain ID `1337`).
- **How tampering is detected:** Calling verification (`verify_evidence_on_chain` / `/api/evidence/<id>/verify`) re-hashes the evidence file on disk, checks the PostgreSQL baseline, and compares against `getEvidenceRecord(fileid)` in `Forensic.sol`. Any mismatch fails verification (`TAMPERED` / `BLOCKCHAIN_MISMATCH`). If Ganache is offline, CIPHORA degrades cleanly to `offline_verified` instead of falsely accusing tampering.

---

## 9. Security and Accountability

Key protections confirmed in CIPHORA:
- **Authentication & Anti-Enumeration:** Scrypt/bcrypt password hashing, configurable password strength policy, 15-minute account lockout after repeated failures, strict server-side verification that selected login role matches database `login.type`, `_DUMMY_PASSWORD_HASH` timing equalization, and identical `401` messages across invalid users, wrong passwords, wrong roles, and pending/disabled accounts.
- **Role & Ownership Enforcement:** JWT role checks plus object-level authorization (`check_report_authorization`, `check_dossier_authorization`, hospital-to-doctor checks, station scoping on Police cases and medical reports, continuity timeline/finding scoping, and Admin-only dossier enforcement).
- **Duplicate-Email Protection:** Global case-insensitive uniqueness (`LOWER(TRIM(email))`) enforced via `pg_advisory_xact_lock`, PostgreSQL trigger `trg_login_email_ci_guard`, and partial unique index `uq_login_email_ci` (preserving historical exception flags).
- **Upload & Path Protection:** Extension allowlists, executable signature blocking (`MZ`, `\x7fELF`, `#!`, Mach-O), image/PDF magic-byte verification, `safe_upload_target` directory confinement, and `403` block on all `/static/uploads/*` HTTP paths.
- **Headers, Rate Limiting & KMS Signing:** CSP, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Cache-Control: no-store` on sensitive routes, sliding-window rate limits on auth/public/federation APIs (`429 + Retry-After`), and Ed25519 manifest/report signing with `LocalEd25519Provider` (or optional Vault KMS abstraction).

**Honest Security Notes:**
- Fallback helpers `get_station_id` (`app/api/police.py`) and `get_lab_id` (`app/api/lab.py`) still contain legacy `ORDER BY ... LIMIT 1` profile fallbacks when a login lacks a profile row, though strict per-report authorization checks reject unauthorized access on sensitive operations.
- Production environments require `FLASK_ENV=production` and strong `>= 32`-byte random `SECRET_KEY` and `CIPHORA_QR_SECRET_KEY` values (enforced fail-closed by `validate_jwt_secret()` and `_get_qr_secret_key()`), with optional verification-only `CIPHORA_QR_PREVIOUS_SECRET_KEYS` preserving previously printed QR codes across rotations.

---

## 10. Technology Stack

CIPHORA combines modern web frontend tooling, a modular Python REST API, relational PostgreSQL persistence, local Ethereum smart contract anchoring, and applied cryptography. Every entry below has been verified directly against `package.json`, `frontend/package.json`, `requirements.txt`, `contracts/Forensic.sol`, `app/`, `blockchain-adapter/`, and `tests/`.

### Stack Overview

| Layer | Technology | Purpose |
|---|---|---|
| **Frontend** | React 19 (`19.2.8`), TypeScript (`~6.0.2`), Vite (`8.2.0`) | User interface and dashboards |
| **Styling** | Tailwind CSS (`4.3.3` via `@tailwindcss/vite`) | Responsive UI and styling |
| **Backend** | Python (`3.13`, `3.10+` compatible), Flask (`3.0.3`) | REST APIs and business logic |
| **Database** | PostgreSQL (`18`) | Persistent application data |
| **ORM & Migrations** | SQLAlchemy (`2.0+`), Alembic (`1.20+`) | Database models and schema migrations |
| **Blockchain** | Solidity (`0.8.21`), Ganache (with Truffle `5.11.5`) | Smart contract development and local blockchain |
| **Blockchain Integration** | Ethers.js `5.8.0` (`ethers@^5.8.0`) | Communicating with the deployed smart contract |
| **Blockchain Adapter** | Node.js (`blockchain-adapter/server.js`) | Connecting Flask backend with Ethers.js |
| **Security** | SHA-256, digital signatures (`Ed25519` via `cryptography`), PyJWT, bcrypt/scrypt, RBAC | Evidence integrity, authenticity, and access control |
| **Testing** | Pytest (`8.0+`) and frontend build/lint tools (`oxlint`, `tsc -b`, `vite build`) | Backend and frontend validation |

### Each Technology Explained Simply

- **React 19, TypeScript & Vite:** React builds reusable UI screens for CIPHORA's five institutional portals (Admin, Police, Hospital, Doctor, Laboratory) and public verification portal. TypeScript catches data-shape mistakes before the browser runs the code. Vite serves the app quickly during local development (`localhost:5173`), proxies `/api/*` requests to Flask (`127.0.0.1:5000`), and compiles production bundles.
- **Tailwind CSS:** Utility-first CSS framework used alongside shared CSS tokens to maintain CIPHORA's dark-charcoal, muted-gold, bronze, and status-color visual system consistently across screen sizes without duplicating large stylesheets.
- **Python & Flask:** Flask runs CIPHORA's REST backend (`app/api/` across 13 modular blueprints and `app/services/`), handling login authentication, role authorization, evidence intake, SHA-256 verification, PDF/QR generation (via ReportLab and `jsqr` on the frontend), and audit logging.
- **PostgreSQL (`ciphora_db`):** The primary relational database storing permanent application records—user accounts, departments, FIRs, evidence metadata, custody transfers, medical/lab examination records, court dossier versions, notifications, and audit trails across 25 SQLAlchemy tables.
- **SQLAlchemy & Alembic:** SQLAlchemy defines database tables and relationships cleanly in Python classes (`app/models/`), while Alembic tracks schema updates sequentially (`0001` through `0011`) so changes—such as case-insensitive duplicate-email triggers, custody recovery tables, and dossier versioning—can be applied reproducibly without losing existing data.
- **Solidity & Ganache:** Solidity (`contracts/Forensic.sol`, compiled with Truffle) defines the smart contract rules (`recordEvidence`, `verifyEvidence`, `getEvidenceRecord`), and Ganache simulates a local Ethereum blockchain network (`127.0.0.1:7545`, Network ID `5777`, Chain ID `1337`) for development and tamper-check testing.
- **Ethers.js `5.8.0` & Node.js Blockchain Adapter:** Rather than talking to Ganache directly from Python, Node.js runs a lightweight local adapter (`blockchain-adapter/server.js` on `127.0.0.1:5055`, with `cli.js` subprocess fallback) powered by `ethers` `5.8.0`.
- **Security Stack (`SHA-256`, Digital Signatures, `RBAC`):** Every uploaded evidence file receives an automatic SHA-256 (plus MD5) fingerprint (`app/services/integrity_service.py`). Issued court dossiers and medical reports use Ed25519 asymmetric signatures (`cryptography`) plus HMAC-SHA256 `CQRF` QR references and RFC 6962 Merkle inclusion proofs. Access is gated by signed HS256 JWT tokens (`PyJWT`), scrypt/bcrypt password hashing, rate limiting (`Flask-Limiter`), upload signature/path checks, and server-side RBAC + object-ownership guards (`@jwt_required()`).
- **Testing & Validation Tools:** Backend behavior, security isolation, dossier lifecycles, and PostgreSQL migrations are tested using `pytest` (`tests/` against isolated SQLite and disposable PostgreSQL databases). Frontend type safety, linting rules, and bundling are verified using TypeScript (`tsc -b`), `oxlint`, and `vite build` (there is no Jest/Vitest/Playwright suite configured in `frontend/`).

### How Components Communicate

1. **Browser -> Frontend -> Flask API:** The user interacts with the React/Vite app (`localhost:5173`). Vite forwards `/api/*` HTTP requests with JWT `Authorization` headers to the Flask API (`127.0.0.1:5000`).
2. **Flask API -> Application Storage & PostgreSQL:** Flask validates roles and permissions, stores uploaded files and generated dossier PDFs in protected local storage (`app/static/uploads/`, blocked from direct HTTP access with `403`), and reads/writes structured metadata in PostgreSQL (`ciphora_db`) via SQLAlchemy.
3. **Flask API -> Node.js Adapter -> Ganache:** When an authorized user anchors or checks an evidence hash on-chain, `BlockchainHelper` (`app/blockchain.py`) sends JSON requests to the local Node.js adapter (`127.0.0.1:5055`, or `node blockchain-adapter/cli.js` if in subprocess mode), which signs/sends JSON-RPC calls via Ethers.js `5.8.0` to `Forensic.sol` running on Ganache (`127.0.0.1:7545`). If Ganache is offline, database and cryptographic workflows still save normally and blockchain checks honestly report offline state.

### Why CIPHORA Uses Ethers.js Instead of Web3.py

CIPHORA originally targeted Python's `web3` (`Web3.py`) library, which depends on the compiled native C extension `bitarray`. On Windows systems protected by **Application Control / Smart App Control policies**, unsigned/blocked native `.pyd` / DLL binaries cause `Web3.py` imports to fail at runtime. Migrating blockchain communication to a dedicated **Node.js + Ethers.js `5.8.0`** adapter eliminated all blocked native binary dependencies while preserving the exact same Solidity smart contract (`Forensic.sol`), Ganache endpoint, contract address, and hash-anchoring behavior.

### Database Storage vs. Blockchain Storage vs. Evidence Files

CIPHORA intentionally separates storage across three distinct layers:

- **Application File Storage (`app/static/uploads/`):** Holds the complete digital evidence files (documents, images, logs, forensic reports, and signed Court Dossier PDFs). These files **never** go onto the blockchain.
- **PostgreSQL (`ciphora_db`):** Holds structured institutional data, user accounts, role permissions, custody logs, medical/lab examination details, dossier manifests, and audit trails. It is fast, relational, and queryable across dashboards.
- **Blockchain (`Forensic.sol` on Ganache):** Stores only compact, append-only integrity checkpoints (`fileid`, `sha256Hash`, `caseRef`, `filename`, `registrar` address, `blockNumber`, and `timestamp`). Anchoring hashes rather than full files keeps sensitive case files private off-chain while providing an external tamper-detection reference outside PostgreSQL.

---

## 11. What Makes CIPHORA Useful?

- **Centralizes fragmented multi-agency handoffs** across Police, Hospitals, Doctors, and Labs in one auditable system.
- **Separates physical custody from technical/medical examination state**, preventing misleading dashboard statuses.
- **Preserves immutable historical baselines and reports**, using formal logged corrections and versioned dossiers (`v1` -> `v2`) instead of silent edits.
- **Supports independent external verification** so third parties do not have to trust internal logins just to validate an issued court dossier PDF or QR code.

---

## 12. What Makes CIPHORA Different from Existing Systems?

Forensic evidence management across institutions varies widely—from informal paper registers and standalone file folders in smaller offices to mature commercial Laboratory Information Management Systems (LIMS) or enterprise Digital Forensic Evidence Management Systems (DFEMS) deployed by large agencies.

CIPHORA does **not** claim to be the first or only system to track digital custody or calculate cryptographic hashes, nor can it make sweeping claims about the internal capabilities of proprietary third-party products. Rather, what distinguishes CIPHORA as an academic and engineering platform is how it **combines** multi-department coordination, strict role separation, immutable correction/versioning lifecycles, Ethers.js-based blockchain hash anchoring, and an unauthenticated 5-plane public verification portal inside a unified, source-auditable open architecture.

### Key Architectural & Workflow Differences

1. **Traditional Evidence Handling vs. Unified Multi-Agency Workflows:** In conventional fragmented setups, Police stations record cases locally, hand off physical or USB files with paper receipts, and wait separately on email or hardcopy letters from Hospitals, Doctors, and Forensic Labs. CIPHORA connects Police, Hospital, Doctor, Laboratory, and Admin dashboards on one shared relational model so handoffs, assignments, and report forwarding follow tracked state transitions.
2. **Evidence Integrity with SHA-256 Baselines:** Rather than relying solely on file names or manual size checks, CIPHORA computes a SHA-256 (and MD5) fingerprint upon exhibit intake, isolates uploaded files from direct web access (`/static/uploads/*` blocked with `403`), and re-verifies on-disk bytes before examination, transfer completion, download, and verification.
3. **Independent Blockchain Integrity Checkpoint:** General enterprise databases are editable by database administrators. CIPHORA adds an optional Ethereum smart contract layer (`Forensic.sol` on local Ganache via a Node.js Ethers.js 5.8 adapter) storing only the exhibit ID, SHA-256 digest, case reference, filename, registrar address, block number, and timestamp. While blockchain anchoring proves whether a hash matches a prior on-chain record (not whether the underlying evidence is truthful), it gives verifiers an external checkpoint outside PostgreSQL.
4. **Dual-Authorization Digital Chain of Custody:** Instead of one-sided log entries, CIPHORA implements timed, token-verified custody handshakes (`custody_transfers`) requiring destination verification of the SHA-256 baseline, backed by chronological `chain_of_custody` events and a formal Admin approval workflow (`custody_recovery_requests`) for cancelled or expired transfers.
5. **Clear Departmental Role Separation & Ownership Checks:** CIPHORA keeps custody ownership separate from clinical and laboratory work (`evidence_status.py`). Hospitals only allocate affiliated, approved Doctors; Doctors can only examine and Ed25519-sign their assigned cases; Police can only receive medical reports tied to their own station's FIRs and are strictly blocked (`403`) from issuing Court Dossiers; Administrators govern user approvals, recovery reviews, and court dossier packaging without acting as examiners.
6. **Versioned Court Dossiers & Public Verification Portal:** Rather than treating generated court PDFs as unverified exports or overwriting revised reports silently, CIPHORA locks issued dossiers against duplicate issuance (`409 Conflict`), enforces a formal `CORRECTION_REQUIRED` -> `NEW_VERSION_DRAFT` -> `SUPERSEDED` versioning chain, embeds RFC 6962 Merkle proofs and Ed25519 signatures, and lets external court officers or public users verify dossier authenticity at `/verify-exhibit` without accessing private PII.
7. **Audit Logging & Account Protection:** Security-relevant events (including role-mismatch login blocks, unauthorized timeline/dossier probes, key denials, and dossier revocations), anti-enumeration login handling, global case-insensitive email uniqueness, and sliding-window rate limits operate together to preserve accountability.

### Comparison Overview

| Capability | Traditional / Common Approach | CIPHORA |
|---|---|---|
| **Evidence management** | Often handled via local folders, paper registers, or disconnected departmental databases without unified lifecycle tracking. | Centralized PostgreSQL-backed exhibit registry with upload magic-byte checks, blocked public static paths (`403`), and role-scoped visibility. |
| **Evidence integrity** | Manual file copying or periodic manual checksum checks that may miss subtle mid-lifecycle file modification. | Automatic intake SHA-256/MD5 baseline plus pre-download, pre-examination, and on-demand integrity verification (`VERIFIED_AUTHENTIC` vs `TAMPERED`). |
| **Chain of custody** | Paper custody forms or single-party spreadsheet entries that can omit confirmation timestamps or transfer failures. | Chronological `chain_of_custody` ledger paired with tokenized dual-authorization handshakes and Admin-reviewed transfer recovery. |
| **Department coordination** | Agencies communicate via separate emails, phone calls, or physical messengers between Police, Hospitals, Doctors, and Labs. | Connected five-dashboard workflows linking FIR intake, Hospital-to-Doctor allocation, Lab analysis, and Police medical report receipt. |
| **Blockchain verification** | Rarely integrated in conventional local workflows; relies solely on internal database trust. | Optional SHA-256 hash anchoring to `Forensic.sol` (Ganache) via a localhost Node.js Ethers.js 5.8 adapter, with honest offline fallback. |
| **Forensic reports** | Static documents/PDFs exchanged manually with limited linkage to tool versions or reproducibility runs. | Structured Lab examination metadata + repeat reproducibility comparisons, plus Ed25519-signed Doctor reports and versioned Hospital corrections. |
| **Court documentation** | Manually compiled binders or static PDFs that can be overwritten without version lineage. | Admin-only `CASE_BUNDLE` dossiers with duplicate-issue locking (`409`), formal correction/new-version superseding, RFC 6962 Merkle proofs, and revocation. |
| **Public verification** | Typically requires contacting the issuing agency directly to ask whether a document is genuine. | Unauthenticated `/verify-exhibit` portal verifying dossier numbers, uploaded PDFs, and `CQRF` QR codes across 5 decoupled cryptographic/DB/chain planes. |
| **Accountability** | Shared system accounts or fragmented logs across separate departmental systems make cross-step tracing harder. | Per-user JWT + RBAC + ownership guards, anti-enumeration auth, duplicate-email locking, and centralized `audit_logs` across roles. |

### Limitations & Future Development Needed

Comparing CIPHORA realistically against full production forensic platforms highlights important gaps that still require future work:
- CIPHORA currently runs blockchain anchoring against **local Ganache**, whereas enterprise deployment requires a governed production EVM/consortium network.
- Production **Vault KMS / HSM** integration, interactive federation approval controls, automated external forensic tool parsers (Autopsy/FTK), dynamic admin controls on static reference tabs (`roles`, `settings`, `toolchains`), and live CI Chrome/Playwright browser E2E verification remain future development items.
- Technical hashes, signatures, and audit trails support evidence verification inside the software, **not** automatic legal admissibility on their own.

**In simple words: What is the main difference between CIPHORA and a conventional forensic evidence management system?**

In a conventional setup, Police, Hospitals, Doctors, and Forensic Labs usually keep separate records, hand over files or reports manually, and courts have no easy self-service way to check whether a final report or evidence copy was altered along the way. CIPHORA puts all five roles into one controlled web workspace where every file gets a digital fingerprint (SHA-256) at the start, every handover requires two-party digital confirmation, revisions preserve earlier versions instead of silently erasing them, key evidence hashes can be checked against a local blockchain record, and anyone with an issued Court Dossier PDF or QR code can verify its authenticity on a public page without logging in.

---

## 13. Future Applications and Enhancements (Planned Future Work)

The following items are **planned future enhancements**, not current implemented features:
- Deploying `Forensic.sol` to an institutional consortium/enterprise EVM network instead of local Ganache.
- Hardened HashiCorp Vault / Hardware Security Module (HSM) key custody in production.
- Interactive federation exchange request approval/rejection UI controls in `FederationAuditSection`.
- Automated parser integrations for external forensic tools (e.g., Autopsy, FTK, EnCase report ingestion).
- Expanded multimedia/large-disk-image streaming support and live CI browser E2E testing with Playwright.

---

## 14. Current Project Limitations

1. **Local Development Blockchain Only:** Ganache (`127.0.0.1:7545`) is a local development network; Ganache GUI restart-persistence testing was kept pending to protect the live test chain.
2. **Browser E2E UI Pass Blocked in Environment:** Automated backend/PG/build checks succeeded (`396 passed`, Vite `lint`/`build` green), while full live Chrome multi-dashboard click-through testing could not run because Chrome remote debugging (`DevToolsActivePort`) was inactive and no local Playwright/Puppeteer runtime was installed.
3. **Partial / Read-Only UI Views:** `AdminDashboard` `roles` and `settings` tabs use static reference cards; `kms` and `anomalies` tabs are read-only; `LabDashboard` `toolchains` tab displays static reference cards; `FederationAuditSection` `requests` tab is read-only; `AdminDashboard` `evidence` tab renders fallback defaults if metadata is missing; `EvidenceContinuitySection` defaults to report `50` when rendered in Admin/Police without exhibit props; `HospitalDashboard`'s standalone handover reject button targets `/handshake/reject` instead of `/handshake/:code/reject`.
4. **No Legal Admissibility Guarantee:** Technical integrity checks and digital signatures assist verification but do not replace legal admissibility procedures or court rules of evidence.
5. **Pre-Existing Historical Dossier State:** Historical test dossier `DOS-20261211-C50-DE9CC976` (`ciphora_db`) was removed during an earlier unisolated test run (now fixed in `app/database.py` and test fixtures) and intentionally left unrecovered inside verified `pg_dump` backups per project preservation directive.

---

## 15. Conclusion

CIPHORA demonstrates how cryptographic integrity checks, strict role isolation, dual-authorization custody tracking, structured examination versioning, and blockchain-backed hash anchoring can work together across institutional boundaries. By separating custody state from clinical and laboratory workflows—and backing public verification with verifiable cryptography while documenting boundaries honestly—the platform provides a practical, transparent foundation for modern digital forensic evidence management.

---

## 16. Feature-to-Dashboard Verification Matrix

Access classifications below reflect actual frontend guards (`ProtectedRoute.tsx`) and backend API authorization (`app/api/*.py`):

| Feature | Admin | Police | Hospital | Doctor | Laboratory | Public |
|---|---|---|---|---|---|---|
| **Login & Logout (`/api/auth/*`)** | Full access | Full access | Full access | Full access | Full access | Not applicable |
| **Account Registration (`/register`)** | Not applicable | Not applicable | Not applicable | Not applicable | Not applicable | Full access |
| **Notifications & Password Change (`/api/user/*`)** | Full access | Full access | Full access | Full access | Full access | No access |
| **User Approvals, Management & Departments** | Full access | No access | No access | No access | No access | No access |
| **Doctor-to-Hospital & Lab-to-Hospital Association** | Full access | No access | No access | No access | No access | No access |
| **System Telemetry, Audit Logs & KMS Health** | Full access | Limited access (own logs) | Limited access (hospital trail) | Limited access (doctor history) | No access | No access |
| **Case / FIR Registration (`/api/police/cases`)** | View only (`/admin/cases`) | Full access | Limited access (`/hospital/cases`) | No access | View only (`/lab/cases`) | No access |
| **Evidence Intake & Registration** | View only | Full access (own station) | Full access (medical) | No access | Full access (`/lab/intake`) | No access |
| **Evidence Download & Integrity Verification** | Full access | Limited access (own cases) | Limited access (hospital cases) | Limited access (assigned only) | Limited access (assigned/custody) | No access |
| **Dual-Auth Custody Handshakes** | Limited access (oversight reject/cancel) | Full access (own cases) | Full access (hospital items) | Limited access (doctor-held items & hospital return) | Full access (lab items) | No access |
| **Custody Transfer Recovery Approval** | Full access (approve/reject) | Limited access (request only) | Limited access (request only) | No access | Limited access (request only) | No access |
| **Blockchain Anchoring (`/anchor`, `/store-blockchain`)** | View only | Full access | No access | No access | Full access | No access |
| **Lab Forensic Examinations & Reproducibility** | Full access | Limited access (view/create scoped) | No access | No access | Full access | No access |
| **Hospital Doctor Allocation & Reassignment** | No access | No access | Full access (affiliated doctors) | No access | No access | No access |
| **Doctor Medical Examination & Ed25519 Report Signing** | No access | No access | No access (reviews/corrects post-submit) | Full access (assigned only) | No access | No access |
| **Hospital Medical Report Acknowledgement & Forwarding** | No access | No access | Full access (hospital orders) | View only (submitted status) | No access | No access |
| **Received Medical Reports (View / Receive / Review / Download)** | No access | Full access (station FIRs only) | Limited access (forwarded status) | No access | No access | No access |
| **Continuity Gap Engine & Anomaly Review** | Full access | Limited access (station cases) | Limited access (timeline only) | No access | Limited access (timeline detail) | No access |
| **Court Dossier Issuance, Versioning & Revocation** | Full access | No access (`403`) | No access (`403`) | No access (`403`) | No access (`403`) | No access |
| **Federation Agencies, Merkle Batches & JSON-LD Export** | Full access (requests UI read-only) | No access | No access | No access | No access | Limited access (export verify/lookup) |
| **Public 5-Plane Dossier & QR Verification + Certificate** | Full access | Full access | Full access | Full access | Full access | Full access (Option A redacted) |

---

## 17. Cross-Department Record Workflow Matrix

| Record Type | Initiates | Processes / Updates | Reviews / Approves | Final / Authorized Recipient(s) |
|---|---|---|---|---|
| **User Account Registration** | Applicant (Public `/register`) | System (`pending` status, hashed password) | Admin (`/admin/users/approve` or `/reject`) | Approved User (Police, Hospital, Lab, Doctor) |
| **Criminal Case / FIR (`crime`)** | Police Officer | Police Station | Admin (oversight view) | Police, Hospital (on request), Lab (lookup) |
| **Evidence Exhibit (`report`)** | Police / Hospital / Lab | Custodian updates via verified transfers; SHA-256 baseline immutable | Receiver verifies SHA-256 on intake/transfer | Current Authorized Custodian & Case Stakeholders |
| **Custody Transfer Handshake (`custody_transfers`)** | Current Custodian (Police / Hospital / Lab / Doctor return) | Destination accepts/rejects or transferor cancels | System checks SHA-256 & token; Admin handles recovery if cancelled/expired | Verified New Custodian |
| **Lab Forensic Examination (`forensic_examinations`)** | Lab Technician (or Admin/Police where permitted) | Lab records tools, OS, artifacts, findings, repeat runs & corrections | Reproducibility engine compares repeat runs | Police, Admin (attestations & dossiers) |
| **Doctor Assignment & Medical Report** | Hospital Admin (`allocate-doctor`) | Doctor accepts/declines, confirms review, examines, signs (Ed25519), submits | Hospital Admin acknowledges or creates versioned correction; Police marks received & reviews | Authorized Police Station (`police/medical-reports`), Hospital |
| **Blockchain Evidence Anchor (`Forensic.sol`)** | Police Officer / Lab Technician | Node.js Ethers.js adapter submits tx to Ganache | Smart contract validates `onlyAuthorized` & SHA-256 format | Any authorized verifier (on-chain SHA-256 check) |
| **Court Dossier & Versions (`forensic_dossiers`)** | Admin (`DRAFT` or immediate issue) | Admin requests correction (`CORRECTION_REQUIRED`) -> creates `NEW_VERSION_DRAFT` -> issues `v2+` (supersedes `v1`) or revokes | System 5-plane cryptographic & Merkle verification | Court / Public Verifiers (`/verify-exhibit`, Option A redacted) |
