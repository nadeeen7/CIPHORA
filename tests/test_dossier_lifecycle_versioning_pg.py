"""
Isolated PostgreSQL Integration & Concurrency Tests for Admin Court Dossier
Creation, Duplicate Issuance Protection, Versioning, Revocation & Crypto Integrity.

Strictly isolated: creates and drops a temporary disposable PostgreSQL database
(`ciphora_test_dossier_<hex>`). Never modifies `ciphora_db`.
"""

import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from urllib.parse import urlparse, urlunparse

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from sqlalchemy import create_engine, text

from app import create_app
from app.config import Config
from app.database import Base, db_session, get_engine, init_engine
from app.models import AuditLog, ChainOfCustody, Crime, Hospital, Lab, Login, Notification, PoliceStation, Report
from app.models.dossier import ForensicDossier, ForensicDossierExhibit
from app.services.dossier_signer import PublicKeyRegistry
from app.services.kms import reset_kms_for_testing
from app.services.kms.local_provider import _LOCAL_KEY_CACHE, _LOCAL_KEY_SOURCES
from app.services.password_policy import hash_password_secure
from tests.conftest import TEST_SECRET_KEY, make_jwt


def _login_admin(client, username: str, password: str) -> dict[str, str]:
    res = client.post("/api/auth/admin/login", json={"username": username, "password": password})
    assert res.status_code == 200, f"Admin login failed: {res.get_json()}"
    token = res.get_json().get("token") or res.get_json().get("access_token")
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture(scope="module")
def isolated_pg_dossier_env(tmp_path_factory):
    base_url = Config.SQLALCHEMY_DATABASE_URI
    if not base_url or not str(base_url).startswith("postgresql"):
        pytest.skip("PostgreSQL URL not configured")

    parsed = urlparse(base_url)
    admin_url = urlunparse(parsed._replace(path="/postgres"))
    tmp_db = f"ciphora_test_dossier_{uuid.uuid4().hex[:8]}"
    tmp_url = urlunparse(parsed._replace(path=f"/{tmp_db}"))

    admin_eng = create_engine(admin_url, isolation_level="AUTOCOMMIT")
    try:
        with admin_eng.connect() as conn:
            conn.execute(text(f'CREATE DATABASE "{tmp_db}"'))
    except Exception as exc:
        pytest.skip(f"Unable to create isolated test PostgreSQL database: {exc}")

    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    tmp_dir = tmp_path_factory.mktemp("dossier_pg_env")
    keys_dir = tmp_dir / "keys"
    pub_dir = keys_dir / "public"
    upload_dir = tmp_dir / "uploads"
    pub_dir.mkdir(parents=True)
    upload_dir.mkdir(parents=True)

    priv = ed25519.Ed25519PrivateKey.generate()
    (keys_dir / "ciphora-ed25519-2026-v1.key").write_bytes(
        priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    )
    (pub_dir / "ciphora-ed25519-2026-v1.pub").write_bytes(
        priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    )

    prev_vals = {
        "DATABASE_URL": os.environ.get("DATABASE_URL"),
        "CIPHORA_KEYS_DIR": os.environ.get("CIPHORA_KEYS_DIR"),
        "CIPHORA_DEFAULT_SIGNING_KEY_ID": os.environ.get("CIPHORA_DEFAULT_SIGNING_KEY_ID"),
        "CIPHORA_QR_SECRET_KEY": os.environ.get("CIPHORA_QR_SECRET_KEY"),
        "CIPHORA_KMS_PROVIDER": os.environ.get("CIPHORA_KMS_PROVIDER"),
        "SECRET_KEY": os.environ.get("SECRET_KEY"),
        "CFG_DB_URL": Config.DATABASE_URL,
        "CFG_SQLA": Config.SQLALCHEMY_DATABASE_URI,
        "CFG_SECRET": Config.SECRET_KEY,
        "CFG_UPLOAD": Config.UPLOAD_FOLDER,
    }
    mig_env = {**os.environ, "DATABASE_URL": tmp_url}

    try:
        _LOCAL_KEY_CACHE.clear()
        _LOCAL_KEY_SOURCES.clear()
        PublicKeyRegistry.clear_for_testing()
        reset_kms_for_testing()

        # Step 1: Migrate to 0008 first (matching current primary ciphora_db baseline)
        up8 = subprocess.run(
            [sys.executable, "-m", "alembic", "upgrade", "0008_multi_exhibit_dossiers"],
            cwd=repo_root,
            env=mig_env,
            capture_output=True,
            text=True,
        )
        assert up8.returncode == 0, f"Alembic upgrade 0008 failed: {up8.stderr}"

        # Point app/env to isolated PostgreSQL DB BEFORE create_app()
        os.environ["DATABASE_URL"] = tmp_url
        os.environ["CIPHORA_KEYS_DIR"] = str(keys_dir)
        os.environ["CIPHORA_DEFAULT_SIGNING_KEY_ID"] = "ciphora-ed25519-2026-v1"
        os.environ["CIPHORA_QR_SECRET_KEY"] = "e" * 64
        os.environ["CIPHORA_KMS_PROVIDER"] = "local"
        os.environ["SECRET_KEY"] = TEST_SECRET_KEY
        Config.DATABASE_URL = tmp_url
        Config.SQLALCHEMY_DATABASE_URI = tmp_url
        Config.SECRET_KEY = TEST_SECRET_KEY
        Config.UPLOAD_FOLDER = str(upload_dir)

        init_engine(tmp_url)
        pw = hash_password_secure("AdminPass!123")

        # Seed users, cases, evidence AND a pre-0011 legacy ACTIVE dossier to test preservation on upgrade
        with db_session() as s:
            u_adm = Login(user_name="adm_dos_pg", password=pw, type="admin", status="approved")
            u_pol = Login(user_name="pol_dos_pg", password=pw, type="police", status="approved")
            u_lab = Login(user_name="lab_dos_pg", password=pw, type="lab", status="approved")
            s.add_all([u_adm, u_pol, u_lab])
            s.flush()
            pol_login_id = u_pol.login_id

            st = PoliceStation(station_name="Central Test Precinct", phone_no="100", email_id="pol_dos@test.local", login_id=u_pol.login_id)
            lb = Lab(name="Central Lab", phone_no="102", email_id="lab_dos@test.local", login_id=u_lab.login_id)
            s.add_all([st, lb])
            s.flush()

            crimes = []
            for idx in range(5):
                c = Crime(
                    crime_type=f"Synthetic Lifecycle Case {idx}",
                    station_id=st.station_id,
                    fir_no=f"FIR-DOS-PG-{idx:03d}",
                    description=f"Test case {idx}",
                    venue_place="Unit",
                    venue_city="Metro",
                    venue_state="State",
                    date_of_crime=datetime.now(timezone.utc).date(),
                )
                s.add(c)
                s.flush()
                crimes.append(c)

            case_reports = {}
            for c_idx, c in enumerate(crimes):
                reps = []
                for e_idx in range(2):
                    fname = f"synth_c{c_idx}_e{e_idx}.bin"
                    payload = f"SYNTHETIC_CASE_{c_idx}_EX_{e_idx}".encode("utf-8")
                    (upload_dir / fname).write_bytes(payload)
                    sha = hashlib.sha256(payload).hexdigest()
                    rep = Report(
                        crime_id=c.crime_id,
                        lab_id=lb.lab_id,
                        file_name=fname,
                        sha256_hash=sha,
                        status="verified",
                        current_custodian_id=u_pol.login_id,
                    )
                    s.add(rep)
                    s.flush()
                    reps.append(rep.report_id)
                    s.add(ChainOfCustody(
                        report_id=rep.report_id,
                        crime_id=c.crime_id,
                        actor_id=u_pol.login_id,
                        action_type="EVIDENCE_COLLECTED",
                        transfer_status="COMPLETED",
                        integrity_status="VERIFIED",
                        notes="Initial collection",
                    ))
                case_reports[c_idx] = (c.crime_id, reps)

            # Seed legacy ACTIVE dossier under 0008 schema (crime 4)
            legacy_manifest = json.dumps({
                "manifest_version": "1.1",
                "dossier_scope": "CASE_BUNDLE",
                "exhibit_count": 2,
                "issuance_context": {"dossier_number": "DOS-LEGACY-2026-001", "generated_at": "2026-12-10T10:00:00Z", "issuing_officer": "adm_dos_pg"},
                "case_metadata": {"fir_no": "FIR-DOS-PG-004", "crime_type": "Synthetic Lifecycle Case 4", "station_name": "Central Test Precinct"},
                "exhibits": [],
                "custody_ledger": [],
            })
            legacy_dossier = ForensicDossier(
                dossier_number="DOS-LEGACY-2026-001",
                report_id=None,
                crime_id=crimes[4].crime_id,
                station_id=st.station_id,
                dossier_scope="CASE_BUNDLE",
                exhibit_count=2,
                generated_by_id=u_adm.login_id,
                issuing_officer_name="adm_dos_pg",
                manifest_version="1.1",
                manifest_payload=legacy_manifest,
                manifest_sha256=hashlib.sha256(legacy_manifest.encode()).hexdigest(),
                pdf_sha256="a" * 64,
                signing_algorithm="Ed25519",
                signing_key_id="ciphora-ed25519-2026-v1",
                signature_hex="b" * 128,
                status="ACTIVE",
            )
            s.add(legacy_dossier)
            s.flush()
            for idx, r_id in enumerate(case_reports[4][1]):
                s.add(ForensicDossierExhibit(
                    dossier_id=legacy_dossier.dossier_id,
                    report_id=r_id,
                    exhibit_order=idx + 1,
                    exhibit_code=f"EXH-{idx + 1:02d}",
                    logical_filename=f"synth_c4_e{idx}.bin",
                    baseline_sha256=hashlib.sha256(f"SYNTHETIC_CASE_4_EX_{idx}".encode()).hexdigest(),
                    leaf_index=idx,
                    leaf_sha256="c" * 64,
                    inclusion_proof_json="[]",
                ))
            legacy_id = legacy_dossier.dossier_id

        # Dispose engine, upgrade isolated DB to head (0011_dossier_lifecycle_versioning)
        import app.database as db_mod
        if db_mod._engine:
            db_mod._engine.dispose()
        up_head = subprocess.run(
            [sys.executable, "-m", "alembic", "upgrade", "head"],
            cwd=repo_root,
            env=mig_env,
            capture_output=True,
            text=True,
        )
        assert up_head.returncode == 0, f"Alembic upgrade head (0011) failed: {up_head.stderr}"

        init_engine(tmp_url)
        app = create_app()
        app.config.update({
            "TESTING": True,
            "SQLALCHEMY_DATABASE_URI": tmp_url,
            "UPLOAD_FOLDER": str(upload_dir),
            "SECRET_KEY": TEST_SECRET_KEY,
        })
        client = app.test_client()
        adm_headers = _login_admin(client, "adm_dos_pg", "AdminPass!123")
        pol_headers = {"Authorization": f"Bearer {make_jwt(pol_login_id, 'police', 'pol_dos_pg')}"}

        yield {
            "app": app,
            "client": client,
            "tmp_url": tmp_url,
            "upload_dir": upload_dir,
            "adm_headers": adm_headers,
            "pol_headers": pol_headers,
            "cases": case_reports,
            "legacy_id": legacy_id,
        }
    finally:
        import app.database as db_mod
        if db_mod._engine:
            db_mod._engine.dispose()
        db_mod._engine = None
        db_mod._SessionFactory = None
        _LOCAL_KEY_CACHE.clear()
        _LOCAL_KEY_SOURCES.clear()
        PublicKeyRegistry.clear_for_testing()
        reset_kms_for_testing()

        for k, v in (
            ("DATABASE_URL", prev_vals["DATABASE_URL"]),
            ("CIPHORA_KEYS_DIR", prev_vals["CIPHORA_KEYS_DIR"]),
            ("CIPHORA_DEFAULT_SIGNING_KEY_ID", prev_vals["CIPHORA_DEFAULT_SIGNING_KEY_ID"]),
            ("CIPHORA_QR_SECRET_KEY", prev_vals["CIPHORA_QR_SECRET_KEY"]),
            ("CIPHORA_KMS_PROVIDER", prev_vals["CIPHORA_KMS_PROVIDER"]),
            ("SECRET_KEY", prev_vals["SECRET_KEY"]),
        ):
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

        Config.DATABASE_URL = prev_vals["CFG_DB_URL"]
        Config.SQLALCHEMY_DATABASE_URI = prev_vals["CFG_SQLA"]
        Config.SECRET_KEY = prev_vals["CFG_SECRET"]
        Config.UPLOAD_FOLDER = prev_vals["CFG_UPLOAD"]

        with admin_eng.connect() as conn:
            conn.execute(
                text(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                    "WHERE datname = :db AND pid <> pg_backend_pid()"
                ),
                {"db": tmp_db},
            )
            conn.execute(text(f'DROP DATABASE IF EXISTS "{tmp_db}"'))
        shutil.rmtree(tmp_dir, ignore_errors=True)


def test_migration_0011_and_legacy_active_preservation(isolated_pg_dossier_env):
    pg_eng = create_engine(isolated_pg_dossier_env["tmp_url"])
    with pg_eng.connect() as conn:
        alembic_rev = conn.execute(text("SELECT version_num FROM alembic_version")).scalar()
        assert alembic_rev == "0011_dossier_versioning"

        row = conn.execute(
            text(
                "SELECT dossier_number, status, version, issued_at, generated_at, signature_hex "
                "FROM forensic_dossiers WHERE dossier_id = :id"
            ),
            {"id": isolated_pg_dossier_env["legacy_id"]},
        ).mappings().one()
        assert row["dossier_number"] == "DOS-LEGACY-2026-001"
        assert row["status"] == "ACTIVE"
        assert row["version"] == 1
        assert row["issued_at"] == row["generated_at"]
        assert row["signature_hex"] == "b" * 128

    # Legacy ACTIVE dossier blocks duplicate issuance on case 4 with 409
    client = isolated_pg_dossier_env["client"]
    crime_id, reps = isolated_pg_dossier_env["cases"][4]
    dup = client.post(
        f"/api/evidence/cases/{crime_id}/dossier/issue",
        json={"report_ids": reps},
        headers=isolated_pg_dossier_env["adm_headers"],
    )
    assert dup.status_code == 409
    assert dup.get_json()["error_code"] == "DOSSIER_ALREADY_ISSUED"


def test_draft_edit_issue_refresh_and_duplicate_409_protection(isolated_pg_dossier_env):
    client = isolated_pg_dossier_env["client"]
    hdr = isolated_pg_dossier_env["adm_headers"]
    crime_id, reps = isolated_pg_dossier_env["cases"][0]

    # Non-admin blocked cleanly
    assert client.post(
        "/api/evidence/dossiers",
        json={"crime_id": crime_id, "report_ids": reps},
        headers=isolated_pg_dossier_env["pol_headers"],
    ).status_code == 403

    # 1. Create draft dossier (single exhibit first, then edit to both)
    draft_res = client.post(
        "/api/evidence/dossiers",
        json={"crime_id": crime_id, "report_ids": [reps[0]], "notes": "Initial review"},
        headers=hdr,
    )
    assert draft_res.status_code == 201, draft_res.get_json()
    draft = draft_res.get_json()
    d_id = draft["dossier_id"]
    d_num = draft["dossier_number"]
    assert draft["status"] == "DRAFT"
    assert draft["version"] == 1
    assert draft["is_draft"] is True
    assert draft["can_issue"] is True
    assert draft["has_signature"] is False
    assert draft["issued_at"] is None

    # Public & certified artifact endpoints reject unissued drafts
    assert client.get(f"/api/public/dossiers/{d_num}/verify").status_code == 404
    assert client.get(f"/api/evidence/dossiers/{d_id}/download", headers=hdr).status_code == 409
    assert client.get(f"/api/evidence/dossiers/{d_id}/qr", headers=hdr).status_code == 409

    # Edit draft to include both exhibits
    edit_res = client.patch(
        f"/api/evidence/dossiers/{d_id}",
        json={"report_ids": reps, "notes": "Added second exhibit"},
        headers=hdr,
    )
    assert edit_res.status_code == 200, edit_res.get_json()
    assert edit_res.get_json()["exhibit_count"] == 2

    # 2. Issue draft successfully
    issue_res = client.post(f"/api/evidence/dossiers/{d_id}/issue", json={}, headers=hdr)
    assert issue_res.status_code == 200, issue_res.get_json()
    issued = issue_res.get_json()
    assert issued["status"] == "ISSUED"
    assert issued["version"] == 1
    assert issued["is_issued"] is True
    assert issued["can_issue"] is False
    assert issued["has_signature"] is True
    assert issued["issued_at"] is not None
    assert len(issued["merkle_root"]) == 64

    # 3 & 4. Simulate Admin Dashboard reload -> Issue action permanently unavailable
    list_res = client.get("/api/evidence/dossiers?status=ISSUED", headers=hdr)
    assert list_res.status_code == 200
    found = [d for d in list_res.get_json()["dossiers"] if d["dossier_id"] == d_id]
    assert len(found) == 1
    assert found[0]["status"] == "ISSUED"
    assert found[0]["can_issue"] is False

    # Editing an issued dossier returns 409
    assert client.patch(f"/api/evidence/dossiers/{d_id}", json={"notes": "Tamper"}, headers=hdr).status_code == 409

    # 6 & 7. Attempt duplicate issuance through backend APIs -> HTTP 409 & zero new rows/notifications
    pg_eng = create_engine(isolated_pg_dossier_env["tmp_url"])
    with pg_eng.connect() as conn:
        before_dossiers = conn.execute(text("SELECT COUNT(*) FROM forensic_dossiers WHERE crime_id = :c"), {"c": crime_id}).scalar()
        before_audit = conn.execute(text("SELECT COUNT(*) FROM audit_logs WHERE action LIKE :p"), {"p": f"%{d_num}%"}).scalar()
        before_notif = conn.execute(text("SELECT COUNT(*) FROM notifications WHERE message LIKE :p"), {"p": f"%{d_num}%"}).scalar()

    dup1 = client.post(f"/api/evidence/dossiers/{d_id}/issue", json={}, headers=hdr)
    dup2 = client.post(f"/api/evidence/cases/{crime_id}/dossier/issue", json={"report_ids": reps}, headers=hdr)
    dup3 = client.post("/api/evidence/dossiers", json={"crime_id": crime_id, "report_ids": reps}, headers=hdr)
    for resp in (dup1, dup2, dup3):
        assert resp.status_code == 409
        assert resp.get_json()["error_code"] == "DOSSIER_ALREADY_ISSUED"

    with pg_eng.connect() as conn:
        assert conn.execute(text("SELECT COUNT(*) FROM forensic_dossiers WHERE crime_id = :c"), {"c": crime_id}).scalar() == before_dossiers
        assert conn.execute(text("SELECT COUNT(*) FROM audit_logs WHERE action LIKE :p"), {"p": f"%{d_num}%"}).scalar() == before_audit
        assert conn.execute(text("SELECT COUNT(*) FROM notifications WHERE message LIKE :p"), {"p": f"%{d_num}%"}).scalar() == before_notif


def test_simultaneous_issuance_concurrency_lock(isolated_pg_dossier_env):
    app = isolated_pg_dossier_env["app"]
    hdr = isolated_pg_dossier_env["adm_headers"]
    crime_id, reps = isolated_pg_dossier_env["cases"][1]

    # Case 1A: Simultaneous direct case issuance (Barrier synchronized)
    barrier_a = threading.Barrier(2)

    def _direct_issue():
        with app.test_client() as c:
            barrier_a.wait(timeout=10)
            return c.post(f"/api/evidence/cases/{crime_id}/dossier/issue", json={"report_ids": reps}, headers=hdr)

    with ThreadPoolExecutor(max_workers=2) as pool:
        futs = [pool.submit(_direct_issue), pool.submit(_direct_issue)]
        results_a = [f.result() for f in futs]

    codes_a = sorted(r.status_code for r in results_a)
    assert codes_a == [201, 409], f"Expected [201, 409], got {codes_a}: {[r.get_json() for r in results_a]}"

    pg_eng = create_engine(isolated_pg_dossier_env["tmp_url"])
    with pg_eng.connect() as conn:
        assert conn.execute(text("SELECT COUNT(*) FROM forensic_dossiers WHERE crime_id = :c"), {"c": crime_id}).scalar() == 1

    # Case 1B: Simultaneous Draft -> Issue requests
    crime_id_b, reps_b = isolated_pg_dossier_env["cases"][2]
    draft_res = isolated_pg_dossier_env["client"].post(
        "/api/evidence/dossiers",
        json={"crime_id": crime_id_b, "report_ids": reps_b},
        headers=hdr,
    )
    assert draft_res.status_code == 201
    draft_id = draft_res.get_json()["dossier_id"]

    barrier_b = threading.Barrier(2)

    def _draft_issue():
        with app.test_client() as c:
            barrier_b.wait(timeout=10)
            return c.post(f"/api/evidence/dossiers/{draft_id}/issue", json={}, headers=hdr)

    with ThreadPoolExecutor(max_workers=2) as pool:
        futs = [pool.submit(_draft_issue), pool.submit(_draft_issue)]
        results_b = [f.result() for f in futs]

    codes_b = sorted(r.status_code for r in results_b)
    assert codes_b == [200, 409], f"Expected [200, 409], got {codes_b}: {[r.get_json() for r in results_b]}"

    with pg_eng.connect() as conn:
        row = conn.execute(
            text("SELECT status, version FROM forensic_dossiers WHERE dossier_id = :id"),
            {"id": draft_id},
        ).mappings().one()
        assert row["status"] == "ISSUED"
        assert row["version"] == 1
        assert conn.execute(text("SELECT COUNT(*) FROM forensic_dossiers WHERE crime_id = :c"), {"c": crime_id_b}).scalar() == 1


def test_correction_new_version_revocation_and_crypto_integrity(isolated_pg_dossier_env):
    client = isolated_pg_dossier_env["client"]
    hdr = isolated_pg_dossier_env["adm_headers"]
    crime_id, reps = isolated_pg_dossier_env["cases"][3]

    # Issue v1 for Case 3
    v1_res = client.post(
        f"/api/evidence/cases/{crime_id}/dossier/issue",
        json={"report_ids": [reps[0]]},
        headers=hdr,
    )
    assert v1_res.status_code == 201
    v1 = v1_res.get_json()
    v1_id = v1["dossier_id"]
    v1_num = v1["dossier_number"]
    v1_manifest_sha = v1["manifest_sha256"]
    v1_pdf_sha = v1["pdf_sha256"]

    # Read original v1 signature directly from DB
    pg_eng = create_engine(isolated_pg_dossier_env["tmp_url"])
    with pg_eng.connect() as conn:
        v1_sig = conn.execute(text("SELECT signature_hex FROM forensic_dossiers WHERE dossier_id = :id"), {"id": v1_id}).scalar()

    # Flag Correction Required
    assert client.post(f"/api/evidence/dossiers/{v1_id}/request-correction", json={"reason": "bad"}, headers=hdr).status_code == 400
    corr_res = client.post(
        f"/api/evidence/dossiers/{v1_id}/request-correction",
        json={"reason": "Missing second physical exhibit in initial bundle"},
        headers=hdr,
    )
    assert corr_res.status_code == 200
    assert corr_res.get_json()["status"] == "CORRECTION_REQUIRED"
    assert client.post(f"/api/evidence/dossiers/{v1_id}/issue", json={}, headers=hdr).status_code == 409

    # Create New Version (mandatory correction reason enforced)
    assert client.post(f"/api/evidence/dossiers/{v1_id}/new-version", json={"reason": "x"}, headers=hdr).status_code == 400
    v2_draft_res = client.post(
        f"/api/evidence/dossiers/{v1_id}/new-version",
        json={"reason": "Include second exhibit and re-notarize Merkle tree"},
        headers=hdr,
    )
    assert v2_draft_res.status_code == 201, v2_draft_res.get_json()
    v2_draft = v2_draft_res.get_json()
    v2_id = v2_draft["dossier_id"]
    assert v2_draft["status"] == "NEW_VERSION_DRAFT"
    assert v2_draft["version"] == 2
    assert v2_draft["parent_dossier_id"] == v1_id
    assert v2_draft["root_dossier_id"] == v1_id

    # Duplicate new-version draft blocked
    assert client.post(
        f"/api/evidence/dossiers/{v1_id}/new-version",
        json={"reason": "Duplicate v2 try"},
        headers=hdr,
    ).status_code == 409

    # Edit v2 draft to include both exhibits, then issue v2
    assert client.patch(f"/api/evidence/dossiers/{v2_id}", json={"report_ids": reps}, headers=hdr).status_code == 200
    v2_issue_res = client.post(f"/api/evidence/dossiers/{v2_id}/issue", json={}, headers=hdr)
    assert v2_issue_res.status_code == 200, v2_issue_res.get_json()
    v2 = v2_issue_res.get_json()
    v2_num = v2["dossier_number"]
    assert v2["status"] == "ISSUED"
    assert v2["version"] == 2
    assert v2["exhibit_count"] == 2
    assert len(v2["merkle_root"]) == 64
    assert v2["manifest_sha256"] != v1_manifest_sha

    # Verify v1 remained preserved untouched except status->SUPERSEDED & superseded_by_id->v2_id
    with pg_eng.connect() as conn:
        v1_after = conn.execute(
            text("SELECT dossier_number, status, superseded_by_id, manifest_sha256, pdf_sha256, signature_hex FROM forensic_dossiers WHERE dossier_id = :id"),
            {"id": v1_id},
        ).mappings().one()
        assert v1_after["dossier_number"] == v1_num
        assert v1_after["status"] == "SUPERSEDED"
        assert v1_after["superseded_by_id"] == v2_id
        assert v1_after["manifest_sha256"] == v1_manifest_sha
        assert v1_after["pdf_sha256"] == v1_pdf_sha
        assert v1_after["signature_hex"] == v1_sig

    # 14. Full Cryptographic Integrity on v2 (PDF, QR, CQRF, Ed25519, RFC 6962, Upload, JSON-LD)
    pdf_res = client.get(f"/api/evidence/dossiers/{v2_id}/download", headers=hdr)
    assert pdf_res.status_code == 200
    assert pdf_res.data.startswith(b"%PDF-")
    assert f"%CIPHORA-DOSSIER:{v2_num}:{v2['manifest_sha256']}%".encode("utf-8") in pdf_res.data

    qr_res = client.get(f"/api/evidence/dossiers/{v2_id}/qr", headers=hdr)
    assert qr_res.status_code == 200
    assert "<svg" in qr_res.get_json()["svg"]

    pub_cqrf = client.get(f"/api/public/verify/{v2['public_reference']}")
    assert pub_cqrf.status_code == 200
    pub_json = pub_cqrf.get_json()
    assert pub_json["version"] == 2
    assert pub_json["verification_summary"]["overall_authentic"] is True
    assert pub_json["verification_summary"]["verdict"] == "VERIFIED_AUTHENTIC"
    assert pub_json["verification_summary"]["plane_1_digital_signature"]["verified"] is True
    assert pub_json["verification_summary"]["plane_2_manifest_and_artifact"]["merkle_verification"]["valid"] is True

    # Superseded v1 links cleanly to v2 on public verification
    pub_v1 = client.get(f"/api/public/dossiers/{v1_num}/verify").get_json()
    assert pub_v1["status"] == "SUPERSEDED"
    assert pub_v1["superseded_by_dossier_number"] == v2_num
    assert pub_v1["verification_summary"]["verdict"] == "SUPERSEDED"

    # Uploaded PDF verification
    up_ok = client.post(
        "/api/public/dossiers/verify-upload",
        data={"file": (io.BytesIO(pdf_res.data), f"{v2_num}.pdf")},
        content_type="multipart/form-data",
    )
    assert up_ok.status_code == 200
    assert up_ok.get_json()["verification_summary"]["overall_authentic"] is True

    # JSON-LD signature verification
    jsonld_res = client.get(f"/api/evidence/dossiers/{v2_id}/jsonld", headers=hdr)
    assert jsonld_res.status_code == 200
    assert client.post("/api/federation/export/verify", json=json.loads(jsonld_res.data.decode("utf-8"))).status_code == 200

    # 13. Revoke v2, check blocks & public portal, then create v3 from revoked v2 cleanly
    rev_res = client.post(
        f"/api/evidence/dossiers/{v2_id}/revoke",
        json={"reason": "Court order superseded exhibit metadata"},
        headers=hdr,
    )
    assert rev_res.status_code == 200
    assert rev_res.get_json()["status"] == "REVOKED"
    assert client.post(f"/api/evidence/dossiers/{v2_id}/issue", json={}, headers=hdr).status_code == 409

    pub_rev = client.get(f"/api/public/dossiers/{v2_num}/verify").get_json()
    assert pub_rev["is_revoked"] is True
    assert pub_rev["revocation_reason"] == "Court order superseded exhibit metadata"
    assert pub_rev["verification_summary"]["overall_authentic"] is False
    assert pub_rev["verification_summary"]["verdict"] == "REVOKED"

    cert_rev = client.get(f"/api/public/dossiers/{v2_num}/certificate")
    assert cert_rev.status_code == 200
    assert cert_rev.headers["X-CIPHORA-Verdict"] == "REVOKED"

    # Authorized correction workflow from Revoked -> v3 Issued while v2 remains REVOKED
    v3_draft_res = client.post(
        f"/api/evidence/dossiers/{v2_id}/new-version",
        json={"reason": "Correct court exhibit description after revocation"},
        headers=hdr,
    )
    assert v3_draft_res.status_code == 201
    v3_id = v3_draft_res.get_json()["dossier_id"]
    assert v3_draft_res.get_json()["version"] == 3

    v3_issue_res = client.post(f"/api/evidence/dossiers/{v3_id}/issue", json={}, headers=hdr)
    assert v3_issue_res.status_code == 200
    v3 = v3_issue_res.get_json()
    assert v3["status"] == "ISSUED"
    assert v3["version"] == 3

    # v2 stays REVOKED in PostgreSQL and publicly!
    pub_v2_still_rev = client.get(f"/api/public/dossiers/{v2_num}/verify").get_json()
    assert pub_v2_still_rev["is_revoked"] is True
    assert pub_v2_still_rev["superseded_by_dossier_number"] == v3["dossier_number"]

    # v3 verifies VERIFIED_AUTHENTIC!
    pub_v3 = client.get(f"/api/public/dossiers/{v3['dossier_number']}/verify").get_json()
    assert pub_v3["verification_summary"]["overall_authentic"] is True
    assert pub_v3["verification_summary"]["verdict"] == "VERIFIED_AUTHENTIC"
