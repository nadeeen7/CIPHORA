"""
Stage E–H Comprehensive Automated & End-to-End Verification Suite:
- Multi-exhibit Court Dossier issuance, authorization, and edge-case validation
- Dynamic 5-plane + RFC 6962 Merkle verification
- Signed Court Dossier PDF download, valid/tampered/certificate-confusion upload tests
- QR SVG & CQRF token + restart persistence verification
- JSON-LD export + Option A PII redaction + DB error 503 handling
- Dossier revocation lifecycle preservation
"""

import os
import json
import pytest
from datetime import datetime, timezone
from werkzeug.security import generate_password_hash
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization

from app import create_app
from app.config import Config
from app.database import init_engine, db_session, Base
from app.models import (
    Login, PoliceStation, Lab, Crime, Report, ChainOfCustody,
    ForensicDossier, ForensicDossierExhibit
)
from app.services.kms import reset_kms_for_testing
from app.services.kms.local_provider import _LOCAL_KEY_CACHE, _LOCAL_KEY_SOURCES
from app.services.dossier_signer import PublicKeyRegistry
from tests.conftest import make_jwt, TEST_SECRET_KEY


@pytest.fixture
def stage_eh_env(tmp_path, monkeypatch):
    _LOCAL_KEY_CACHE.clear()
    _LOCAL_KEY_SOURCES.clear()
    PublicKeyRegistry.clear_for_testing()
    reset_kms_for_testing()

    keys_dir = tmp_path / "keys"
    pub_dir = keys_dir / "public"
    pub_dir.mkdir(parents=True)
    priv = ed25519.Ed25519PrivateKey.generate()
    raw_priv = priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    raw_pub = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    (keys_dir / "ciphora-ed25519-2026-v1.key").write_bytes(raw_priv)
    (pub_dir / "ciphora-ed25519-2026-v1.pub").write_bytes(raw_pub)

    monkeypatch.setenv("CIPHORA_KEYS_DIR", str(keys_dir))
    monkeypatch.setenv("CIPHORA_DEFAULT_SIGNING_KEY_ID", "ciphora-ed25519-2026-v1")
    monkeypatch.setenv("CIPHORA_QR_SECRET_KEY", "c" * 64)
    monkeypatch.setenv("CIPHORA_KMS_PROVIDER", "local")

    db_file = tmp_path / "stage_eh.sqlite3"
    db_url = f"sqlite:///{db_file.as_posix()}"
    upload_dir = tmp_path / "uploads"
    upload_dir.mkdir(parents=True)

    monkeypatch.setenv("DATABASE_URL", db_url)
    monkeypatch.setattr(Config, "DATABASE_URL", db_url)
    monkeypatch.setattr(Config, "SQLALCHEMY_DATABASE_URI", db_url)
    monkeypatch.setattr(Config, "SECRET_KEY", TEST_SECRET_KEY)
    monkeypatch.setenv("SECRET_KEY", TEST_SECRET_KEY)
    app = create_app()
    app.config.update({
        "TESTING": True,
        "SQLALCHEMY_DATABASE_URI": db_url,
        "UPLOAD_FOLDER": str(upload_dir),
        "SECRET_KEY": TEST_SECRET_KEY,
    })
    engine = init_engine(db_url)
    Base.metadata.create_all(engine)

    with db_session() as s:
        u_adm = Login(user_name="adm_eh", password=generate_password_hash("pw"), type="admin", status="approved")
        u_p1 = Login(user_name="pol_eh_1", password=generate_password_hash("pw"), type="police", status="approved")
        u_p2 = Login(user_name="pol_eh_2", password=generate_password_hash("pw"), type="police", status="approved")
        u_lab = Login(user_name="lab_eh", password=generate_password_hash("pw"), type="lab", status="approved")
        s.add_all([u_adm, u_p1, u_p2, u_lab])
        s.flush()

        st1 = PoliceStation(station_name="Alpha Precinct", phone_no="111", email_id="a@p.gov", login_id=u_p1.login_id)
        st2 = PoliceStation(station_name="Beta Precinct", phone_no="222", email_id="b@p.gov", login_id=u_p2.login_id)
        lb = Lab(name="FSL Lab", phone_no="333", email_id="l@f.gov", login_id=u_lab.login_id)
        s.add_all([st1, st2, lb])
        s.flush()

        c1 = Crime(
            crime_type="Synthetic Cyber Breach",
            station_id=st1.station_id,
            fir_no="SYNTH-FIR-2026-8801",
            description="Multi-exhibit synthetic case",
            venue_place="Server Room",
            venue_city="Metro",
            venue_state="State",
            date_of_crime=datetime.now(timezone.utc).date(),
        )
        c2 = Crime(
            crime_type="Cross Station Case",
            station_id=st2.station_id,
            fir_no="SYNTH-FIR-2026-8802",
            description="Station 2 isolated case",
            venue_place="Branch",
            venue_city="Metro",
            venue_state="State",
            date_of_crime=datetime.now(timezone.utc).date(),
        )
        s.add_all([c1, c2])
        s.flush()

        # Create 3 valid synthetic evidence files on disk + hashes + 1 missing-baseline exhibit
        import hashlib
        rep_ids_c1 = []
        for idx, name in enumerate(["synth_disk_1.bin", "synth_mem_2.bin", "synth_log_3.bin"]):
            payload = f"SYNTHETIC_EVIDENCE_PAYLOAD_{idx}".encode("utf-8")
            (upload_dir / name).write_bytes(payload)
            sha = hashlib.sha256(payload).hexdigest()
            rep = Report(crime_id=c1.crime_id, lab_id=lb.lab_id, file_name=name, sha256_hash=sha, status="verified", current_custodian_id=u_p1.login_id)
            s.add(rep)
            s.flush()
            rep_ids_c1.append(rep.report_id)
            s.add(ChainOfCustody(
                report_id=rep.report_id,
                crime_id=c1.crime_id,
                actor_id=u_p1.login_id,
                action_type="EVIDENCE_COLLECTED",
                transfer_status="COMPLETED",
                integrity_status="VERIFIED",
                notes=f"Collected {name}",
            ))

        rep_no_hash = Report(crime_id=c1.crime_id, lab_id=lb.lab_id, file_name="no_hash.bin", sha256_hash="", status="pending")
        rep_other_case = Report(crime_id=c2.crime_id, lab_id=lb.lab_id, file_name="other.bin", sha256_hash="9" * 64, status="verified")
        s.add_all([rep_no_hash, rep_other_case])
        s.flush()

        info = {
            "app": app,
            "client": app.test_client(),
            "keys_dir": keys_dir,
            "crime1_id": c1.crime_id,
            "crime2_id": c2.crime_id,
            "rep_ids_c1": rep_ids_c1,
            "rep_no_hash_id": rep_no_hash.report_id,
            "rep_other_case_id": rep_other_case.report_id,
            "adm_headers": {"Authorization": f"Bearer {make_jwt(u_adm.login_id, 'admin', 'adm_eh')}"},
            "p1_headers": {"Authorization": f"Bearer {make_jwt(u_p1.login_id, 'police', 'pol_eh_1')}"},
            "p2_headers": {"Authorization": f"Bearer {make_jwt(u_p2.login_id, 'police', 'pol_eh_2')}"},
        }

    yield info

    import app.database as db_mod
    if db_mod._engine:
        db_mod._engine.dispose()
    db_mod._engine = None
    db_mod._SessionFactory = None
    _LOCAL_KEY_CACHE.clear()
    _LOCAL_KEY_SOURCES.clear()
    PublicKeyRegistry.clear_for_testing()
    reset_kms_for_testing()


def test_multi_exhibit_validation_and_cross_station_authorization(stage_eh_env):
    client = stage_eh_env["client"]
    c1 = stage_eh_env["crime1_id"]
    c2 = stage_eh_env["crime2_id"]
    reps = stage_eh_env["rep_ids_c1"]

    # Police role blocked from Court Dossier eligible-cases and issuance (Admin-only)
    res_p2_cases = client.get("/api/evidence/dossiers/eligible-cases", headers=stage_eh_env["p2_headers"])
    assert res_p2_cases.status_code == 403
    assert client.post(f"/api/evidence/cases/{c1}/dossier/issue", json={"report_ids": reps}, headers=stage_eh_env["p2_headers"]).status_code == 403
    assert client.post(f"/api/evidence/cases/{c1}/dossier/issue", json={"report_ids": reps}, headers=stage_eh_env["p1_headers"]).status_code == 403

    # Admin eligible cases include c1 and c2
    res_adm_cases = client.get("/api/evidence/dossiers/eligible-cases", headers=stage_eh_env["adm_headers"])
    assert res_adm_cases.status_code == 200
    assert {c["crime_id"] for c in res_adm_cases.get_json()["cases"]} >= {c1, c2}

    # Invalid FIR
    assert client.post("/api/evidence/cases/99999/dossier/issue", json={"report_ids": reps}, headers=stage_eh_env["adm_headers"]).status_code == 404

    # Duplicate exhibits rejected
    assert client.post(f"/api/evidence/cases/{c1}/dossier/issue", json={"report_ids": [reps[0], reps[0]]}, headers=stage_eh_env["adm_headers"]).status_code == 400

    # Cross-case exhibit rejected
    assert client.post(f"/api/evidence/cases/{c1}/dossier/issue", json={"report_ids": [reps[0], stage_eh_env["rep_other_case_id"]]}, headers=stage_eh_env["adm_headers"]).status_code == 400

    # Missing SHA-256 baseline rejected
    assert client.post(f"/api/evidence/cases/{c1}/dossier/issue", json={"report_ids": [reps[0], stage_eh_env["rep_no_hash_id"]]}, headers=stage_eh_env["adm_headers"]).status_code == 400


def test_full_multi_exhibit_e2e_pdf_qr_revocation_and_restart(stage_eh_env, monkeypatch):
    from app.blockchain import BlockchainHelper
    monkeypatch.setattr(BlockchainHelper, "is_connected", lambda self: False)
    monkeypatch.setattr(
        BlockchainHelper,
        "verify_evidence_on_chain",
        lambda self, r_id, sha: {"connected": False, "anchored": False, "matched": False, "status": "offline"},
    )
    client = stage_eh_env["client"]
    c1 = stage_eh_env["crime1_id"]
    reps = stage_eh_env["rep_ids_c1"]

    # 1. Police cannot issue; Admin issues 3-exhibit CASE_BUNDLE dossier
    assert client.post(
        f"/api/evidence/cases/{c1}/dossier/issue",
        json={"report_ids": reps},
        headers=stage_eh_env["p1_headers"],
    ).status_code == 403
    issue_res = client.post(
        f"/api/evidence/cases/{c1}/dossier/issue",
        json={"report_ids": reps},
        headers=stage_eh_env["adm_headers"],
    )
    assert issue_res.status_code == 201
    issued = issue_res.get_json()
    d_id = issued["dossier_id"]
    d_num = issued["dossier_number"]
    qr_ref = issued["public_reference"]
    assert issued["dossier_scope"] == "CASE_BUNDLE"
    assert issued["exhibit_count"] == 3
    assert issued["report_id"] is None
    assert len(issued["merkle_root"]) == 64
    assert len(issued["exhibits"]) == 3
    assert qr_ref.startswith("CQRF.")

    # Police roles cannot view/download/revoke dossiers
    assert client.get(f"/api/evidence/dossiers/{d_id}", headers=stage_eh_env["p2_headers"]).status_code == 403
    assert client.get(f"/api/evidence/dossiers/{d_id}/download", headers=stage_eh_env["p2_headers"]).status_code == 403
    assert client.post(f"/api/evidence/dossiers/{d_id}/revoke", json={"reason": "Unauthorized try"}, headers=stage_eh_env["p2_headers"]).status_code == 403

    # 2. Download real signed Court Dossier PDF & verify marker
    pdf_res = client.get(f"/api/evidence/dossiers/{d_id}/download", headers=stage_eh_env["adm_headers"])
    assert pdf_res.status_code == 200
    pdf_bytes = pdf_res.data
    assert b"%PDF-" in pdf_bytes
    assert f"%CIPHORA-DOSSIER:{d_num}:{issued['manifest_sha256']}%".encode("utf-8") in pdf_bytes

    # 3. QR SVG endpoint works
    qr_res = client.get(f"/api/evidence/dossiers/{d_id}/qr", headers=stage_eh_env["adm_headers"])
    assert qr_res.status_code == 200
    assert "<svg" in qr_res.get_json()["svg"]

    # 4. Simulate full application restart (clear all key/registry singletons)
    _LOCAL_KEY_CACHE.clear()
    _LOCAL_KEY_SOURCES.clear()
    PublicKeyRegistry.clear_for_testing()
    reset_kms_for_testing()

    # 5. Unauthenticated Public Verification via Docket Reference
    pub_ref_res = client.get(f"/api/public/dossiers/{d_num}/verify")
    assert pub_ref_res.status_code == 200
    pub_data = pub_ref_res.get_json()
    assert pub_data["exhibit_count"] == 3
    assert len(pub_data["exhibits"]) == 3
    assert "dossier_id" not in pub_data and "report_id" not in pub_data
    assert pub_data["verification_summary"]["overall_authentic"] is True
    assert pub_data["verification_summary"]["verdict"] == "VERIFIED_AUTHENTIC"
    assert pub_data["verification_summary"]["plane_2_manifest_and_artifact"]["merkle_verification"]["valid"] is True
    assert pub_data["verification_summary"]["plane_4_physical_evidence"]["status"] == "VERIFIED_AUTHENTIC"

    # 6. Unauthenticated Public Verification via CQRF QR Reference after restart
    pub_qr_res = client.get(f"/api/public/verify/{qr_ref}")
    assert pub_qr_res.status_code == 200
    assert pub_qr_res.get_json()["verification_summary"]["overall_authentic"] is True

    # Tampered CQRF token rejected
    bad_qr = qr_ref[:-4] + ("0000" if not qr_ref.endswith("0000") else "1111")
    assert client.get(f"/api/public/verify/{bad_qr}").status_code == 400

    # 7. Unauthenticated PDF Upload Verification (field 'file') — authentic vs tampered vs certificate
    import io
    up_ok = client.post("/api/public/dossiers/verify-upload", data={"file": (io.BytesIO(pdf_bytes), f"{d_num}.pdf")}, content_type="multipart/form-data")
    assert up_ok.status_code == 200
    up_ok_json = up_ok.get_json()
    assert up_ok_json["verification_summary"]["overall_authentic"] is True
    assert up_ok_json["verification_summary"]["plane_4_physical_evidence"]["status"] == "ORIGINAL_FILE_NOT_CHECKED"

    tampered_pdf = pdf_bytes + b"\n%TAMPERED_BYTE%\n"
    up_bad = client.post("/api/public/dossiers/verify-upload", data={"file": (io.BytesIO(tampered_pdf), "tampered.pdf")}, content_type="multipart/form-data")
    assert up_bad.status_code == 200
    assert up_bad.get_json()["verification_summary"]["overall_authentic"] is False
    assert up_bad.get_json()["verification_summary"]["plane_2_manifest_and_artifact"]["artifact_status"] == "PDF_EXHIBIT_TAMPERED"

    # Certificate uploaded in place of Court Dossier PDF -> rejected 422
    cert_res = client.get(f"/api/public/dossiers/{d_num}/certificate")
    assert cert_res.status_code == 200
    up_cert = client.post("/api/public/dossiers/verify-upload", data={"file": (io.BytesIO(cert_res.data), "cert.pdf")}, content_type="multipart/form-data")
    assert up_cert.status_code == 422
    assert up_cert.get_json()["error_code"] == "INVALID_DOCUMENT_TYPE"

    # 8. Authenticated & Public JSON-LD export + cryptographic verify
    exp_auth = client.get(f"/api/evidence/dossiers/{d_id}/jsonld", headers=stage_eh_env["adm_headers"])
    assert exp_auth.status_code == 200
    pkg_auth = json.loads(exp_auth.data.decode("utf-8"))
    assert pkg_auth["exhibit_metadata"]["exhibit_count"] == 3
    assert client.post("/api/federation/export/verify", json=pkg_auth).status_code == 200

    exp_pub = client.get(f"/api/federation/export/{d_num}")
    assert exp_pub.status_code == 200
    pkg_pub = exp_pub.get_json()
    assert "pol_eh_1" not in json.dumps(pkg_pub)  # PII redacted

    # 9. Revocation reflected publicly & preserves record
    rev_res = client.post(
        f"/api/evidence/dossiers/{d_id}/revoke",
        json={"reason": "Synthetic revocation verification drill"},
        headers=stage_eh_env["adm_headers"],
    )
    assert rev_res.status_code == 200
    pub_after_rev = client.get(f"/api/public/dossiers/{d_num}/verify")
    assert pub_after_rev.status_code == 200
    assert pub_after_rev.get_json()["is_revoked"] is True
    assert pub_after_rev.get_json()["verification_summary"]["overall_authentic"] is False
    assert pub_after_rev.get_json()["verification_summary"]["verdict"] == "REVOKED"


def test_public_verify_db_failure_returns_503_no_fake_fallback(stage_eh_env, monkeypatch):
    client = stage_eh_env["client"]

    # Malformed / empty references safely rejected (no fake DOS-2026-0104)
    assert client.get("/api/public/dossiers/DOS-2026-0104/verify").status_code == 404
    assert client.get("/api/public/dossiers/bad$ref/verify").status_code == 400

    # Simulated DB failure -> strict 503 STORAGE_UNAVAILABLE
    from contextlib import contextmanager
    @contextmanager
    def broken_db():
        raise RuntimeError("Simulated database outage")
        yield  # pragma: no cover

    monkeypatch.setattr("app.api.public_verify.db_session", broken_db)
    res_503 = client.get("/api/public/dossiers/DOS-2026-0104/verify")
    assert res_503.status_code == 503
    assert res_503.get_json()["error_code"] == "STORAGE_UNAVAILABLE"


def test_dossier_issuance_and_revocation_without_login_id_1(tmp_path, monkeypatch):
    """
    Regression test for FK failures when PostgreSQL admin login_id != 1 (e.g. login_id=46
    with no user row at login_id=1). Enables SQLite PRAGMA foreign_keys=ON to mirror
    strict PostgreSQL FK enforcement across single-exhibit, CASE_BUNDLE, and revocation.
    """
    import hashlib
    from sqlalchemy import event
    from app.models import Hospital, Notification

    _LOCAL_KEY_CACHE.clear()
    _LOCAL_KEY_SOURCES.clear()
    PublicKeyRegistry.clear_for_testing()
    reset_kms_for_testing()

    keys_dir = tmp_path / "keys_non1"
    pub_dir = keys_dir / "public"
    pub_dir.mkdir(parents=True)
    priv = ed25519.Ed25519PrivateKey.generate()
    raw_priv = priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    raw_pub = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    (keys_dir / "ciphora-ed25519-2026-v1.key").write_bytes(raw_priv)
    (pub_dir / "ciphora-ed25519-2026-v1.pub").write_bytes(raw_pub)

    monkeypatch.setenv("CIPHORA_KEYS_DIR", str(keys_dir))
    monkeypatch.setenv("CIPHORA_DEFAULT_SIGNING_KEY_ID", "ciphora-ed25519-2026-v1")
    monkeypatch.setenv("CIPHORA_QR_SECRET_KEY", "d" * 64)
    monkeypatch.setenv("CIPHORA_KMS_PROVIDER", "local")
    monkeypatch.setattr(Config, "SECRET_KEY", TEST_SECRET_KEY)
    monkeypatch.setenv("SECRET_KEY", TEST_SECRET_KEY)

    db_file = tmp_path / "non_id1_fk.sqlite3"
    db_url = f"sqlite:///{db_file.as_posix()}"
    upload_dir = tmp_path / "uploads_non1"
    upload_dir.mkdir(parents=True)

    monkeypatch.setenv("DATABASE_URL", db_url)
    monkeypatch.setattr(Config, "DATABASE_URL", db_url)
    monkeypatch.setattr(Config, "SQLALCHEMY_DATABASE_URI", db_url)
    if hasattr(Config, "JWT_SECRET"):
        monkeypatch.setattr(Config, "JWT_SECRET", TEST_SECRET_KEY)
    monkeypatch.setenv("JWT_SECRET", TEST_SECRET_KEY)

    app = create_app()
    app.config.update({
        "TESTING": True,
        "SQLALCHEMY_DATABASE_URI": db_url,
        "UPLOAD_FOLDER": str(upload_dir),
        "SECRET_KEY": TEST_SECRET_KEY,
    })
    engine = init_engine(db_url)

    @event.listens_for(engine, "connect")
    def _enable_fk(dbapi_conn, _conn_record):
        cursor = dbapi_conn.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(engine)

    with db_session() as s:
        u_adm = Login(login_id=46, user_name="admin_non1", password=generate_password_hash("pw"), type="admin", status="approved")
        u_pol = Login(login_id=47, user_name="pol_non1", password=generate_password_hash("pw"), type="police", status="approved")
        u_hosp = Login(login_id=48, user_name="hosp_non1", password=generate_password_hash("pw"), type="hospital", status="approved")
        u_lab = Login(login_id=49, user_name="lab_non1", password=generate_password_hash("pw"), type="lab", status="approved")
        s.add_all([u_adm, u_pol, u_hosp, u_lab])
        s.flush()

        st = PoliceStation(station_name="Non-ID1 Precinct", phone_no="100", email_id="p47@test.gov", login_id=47)
        hosp = Hospital(name="Non-ID1 Hospital", phone_no="101", email_id="h48@test.gov", login_id=48)
        s.add_all([st, hosp])
        s.flush()
        lb = Lab(name="Non-ID1 Lab", phone_no="102", email_id="l49@test.gov", hospital_id=hosp.hospital_id, login_id=49)
        s.add(lb)
        s.flush()

        crime = Crime(
            crime_type="Synthetic Audit Case",
            station_id=st.station_id,
            fir_no="SYNTH-FIR-NON1-001",
            description="Synthetic test without login_id=1",
            venue_place="Lab",
            venue_city="Metro",
            venue_state="State",
            date_of_crime=datetime.now(timezone.utc).date(),
        )
        s.add(crime)
        s.flush()
        crime_id = crime.crime_id

        rep_ids = []
        for idx, fname in enumerate(["non1_ev1.bin", "non1_ev2.bin"]):
            payload = f"NON_ID1_SYNTH_{idx}".encode("utf-8")
            (upload_dir / fname).write_bytes(payload)
            sha = hashlib.sha256(payload).hexdigest()
            rep = Report(
                crime_id=crime_id,
                lab_id=lb.lab_id,
                file_name=fname,
                sha256_hash=sha,
                status="verified",
                current_custodian_id=47,
            )
            s.add(rep)
            s.flush()
            rep_ids.append(rep.report_id)
            s.add(ChainOfCustody(
                report_id=rep.report_id,
                crime_id=crime_id,
                actor_id=47,
                action_type="EVIDENCE_COLLECTED",
                transfer_status="COMPLETED",
                integrity_status="VERIFIED",
                notes="Synthetic collection",
            ))

    client = app.test_client()
    adm_headers = {"Authorization": f"Bearer {make_jwt(46, 'admin', 'admin_non1')}"}

    try:
        # 1. Invalid evidence selection rejected without orphaned records
        bad_empty = client.post(
            f"/api/evidence/cases/{crime_id}/dossier/issue",
            json={"report_ids": []},
            headers=adm_headers,
        )
        assert bad_empty.status_code == 400
        assert "error" in bad_empty.get_json()

        bad_missing = client.post(
            f"/api/evidence/cases/{crime_id}/dossier/issue",
            json={"report_ids": [999999]},
            headers=adm_headers,
        )
        assert bad_missing.status_code in (400, 404)
        assert "error" in bad_missing.get_json()

        # 2. Single-exhibit dossier issuance via legacy single-report & case endpoint
        single_res = client.post(
            f"/api/evidence/{rep_ids[0]}/dossier/issue",
            json={},
            headers=adm_headers,
        )
        assert single_res.status_code == 201, single_res.get_data(as_text=True)
        single_json = single_res.get_json()
        assert single_json["exhibit_count"] == 1
        assert single_json["dossier_scope"] == "SINGLE_EXHIBIT"
        assert single_json["signing_algorithm"] == "Ed25519"

        single_case_res = client.post(
            f"/api/evidence/cases/{crime_id}/dossier/issue",
            json={"report_ids": [rep_ids[0]]},
            headers=adm_headers,
        )
        assert single_case_res.status_code == 201, single_case_res.get_data(as_text=True)
        single_case_json = single_case_res.get_json()
        assert single_case_json["exhibit_count"] == 1
        assert single_case_json["dossier_scope"] == "CASE_BUNDLE"

        # 3. Multi-exhibit CASE_BUNDLE issuance
        bundle_res = client.post(
            f"/api/evidence/cases/{crime_id}/dossier/issue",
            json={"report_ids": rep_ids},
            headers=adm_headers,
        )
        assert bundle_res.status_code == 201, bundle_res.get_data(as_text=True)
        bundle = bundle_res.get_json()
        assert bundle["dossier_scope"] == "CASE_BUNDLE"
        assert bundle["exhibit_count"] == 2
        assert bundle["dossier_number"].startswith("DOS-")

        # 4. Registry listing + PDF + Public Verification
        list_res = client.get("/api/evidence/dossiers", headers=adm_headers)
        assert list_res.status_code == 200
        listed_nums = {d["dossier_number"] for d in list_res.get_json()["dossiers"]}
        assert bundle["dossier_number"] in listed_nums

        pdf_res = client.get(f"/api/evidence/dossiers/{bundle['dossier_id']}/download", headers=adm_headers)
        assert pdf_res.status_code == 200
        assert pdf_res.data.startswith(b"%PDF-")

        from unittest.mock import patch
        from app.blockchain import BlockchainHelper
        with patch.object(BlockchainHelper, "is_connected", return_value=False), \
             patch.object(BlockchainHelper, "verify_evidence_on_chain", return_value={"connected": False, "anchored": False, "matched": False, "status": "offline"}):
            pub_res = client.get(f"/api/public/dossiers/{bundle['dossier_number']}/verify")
            assert pub_res.status_code == 200
            assert pub_res.get_json()["verification_summary"]["overall_authentic"] is True

            qr_res = client.get(f"/api/public/verify/{bundle['public_reference']}")
            assert qr_res.status_code == 200
            assert qr_res.get_json()["verification_summary"]["overall_authentic"] is True

        # 5. Revocation without login_id=1
        rev_res = client.post(
            f"/api/evidence/dossiers/{bundle['dossier_id']}/revoke",
            json={"reason": "Non-ID1 FK regression test revocation"},
            headers=adm_headers,
        )
        assert rev_res.status_code == 200

        with db_session() as s:
            notifs = s.query(Notification).filter_by(login_id=46).all()
            assert len(notifs) >= 3
            assert s.query(Notification).filter_by(login_id=1).count() == 0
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
